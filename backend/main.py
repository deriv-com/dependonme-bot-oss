"""FastAPI application for the DependOnMe backend."""

import logging
import os
import sys
from contextlib import asynccontextmanager
from fastapi import FastAPI, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.exceptions import RequestValidationError

from config import get_settings
from version import BACKEND_VERSION as _BACKEND_VERSION


# Log to stdout so container platforms collect it
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s [%(levelname)s] %(name)s: %(message)s',
    handlers=[logging.StreamHandler(sys.stdout)]
)
logger = logging.getLogger(__name__)

# Marks role records created from ADMIN_GITHUB_LOGINS, so they can be revoked when the login is
# removed from that setting. Roles set in the admin UI carry ROLE_SOURCE_ADMIN_UI instead.
ROLE_SOURCE_ENV_SEED = "admin_github_logins"

from models import HealthResponse
from services import (
    AuthService,
    GitHubService,
    ScannerService,
    AIService,
    NotificationService,
    AnalyticsService,
    OrgScanService,
)
from services.github_app_auth import GitHubAppAuthService
from routers import auth, repos, issues, subscriptions, admin, stale_repos
from routers import analytics as analytics_router_module


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Application lifespan manager."""
    import asyncio as _asyncio

    # Startup
    settings = get_settings()
    features = settings.feature_summary()
    logger.info(
        "[Startup] Features: %s",
        ", ".join(f"{name}={'on' if enabled else 'off'}" for name, enabled in features.items()),
    )
    if settings.ai_configured:
        logger.info(
            "AI: %s (model: %s)",
            settings.llm_base_url or "OpenAI default endpoint",
            settings.llm_model,
        )
    else:
        logger.warning("AI: LLM_API_KEY / LLM_MODEL not set — AI fix/dismiss features disabled")

    # Pre-warm GCS client to avoid first-request delay
    try:
        from models.json_store import _get_gcs_bucket
        logger.info("🔥 [Startup] Pre-warming GCS client...")
        _get_gcs_bucket()
        logger.info("✅ [Startup] GCS client pre-warmed successfully")
    except Exception as e:
        logger.warning(f"⚠️ [Startup] GCS pre-warm failed (non-critical): {e}")

    # Org scan state lives in GCS; after a crash/restart no worker is running but ``scanning`` may
    # still be true — clear so the admin UI is not stuck on "in progress" forever.
    try:
        from models.json_store import org_scan_progress_store

        prog = org_scan_progress_store.get()
        if isinstance(prog, dict) and prog.get("scanning"):
            org_scan_progress_store.patch(
                {
                    "scanning": False,
                    "cancel_requested": False,
                    "current_full_name": None,
                    "error": None,
                    "repos_completed": 0,
                    "repos_total": 0,
                    "last_completed_full_name": None,
                    "started_at": None,
                    "heartbeat_at": None,
                    "scan_batch_run_id": None,
                }
            )
            logger.info(
                "✅ [Startup] Reset stale org-scan progress (no worker after restart)"
            )
    except Exception as e:
        logger.warning("⚠️ [Startup] Org scan progress reset skipped: %s", e)

    # Seed roles: ensure configured ADMIN_USERS have an admin record in roles_store
    try:
        from models import users_store, roles_store
        from services.identity_pins import login_matches_pinned
        admin_usernames_lower = [u.lower() for u in settings.ADMIN_USERS]
        users_by_id = {u.get("id"): u for u in users_store.get_all() if u.get("id")}
        # Revoke seeded admin records whose login was removed from ADMIN_GITHUB_LOGINS (or whose
        # account no longer matches the pinned GitHub id). Roles set in the admin UI are kept.
        for rec in roles_store.get_all():
            if rec.get("source") != ROLE_SOURCE_ENV_SEED:
                continue
            seeded_user = users_by_id.get(rec.get("user_id")) or {}
            gh = (seeded_user.get("github_username") or "").strip().lower()
            if gh in admin_usernames_lower and login_matches_pinned(seeded_user, settings.ADMIN_USERS):
                continue
            roles_store.delete(rec["id"])
            logger.info(
                "✅ [Startup] Revoked seeded admin role for %s (no longer in ADMIN_GITHUB_LOGINS)",
                rec.get("github_username") or rec.get("user_id"),
            )
        for user in users_by_id.values():
            gh = (user.get("github_username") or "").strip().lower()
            if not gh or gh not in admin_usernames_lower:
                continue
            # Only the GitHub account pinned to this login (see services/identity_pins.py).
            if not login_matches_pinned(user, settings.ADMIN_USERS):
                continue
            user_id = user.get("id")
            if not user_id:
                continue
            if roles_store.find_one(user_id=user_id) is not None:
                continue
            roles_store.insert({
                "user_id": user_id,
                "github_username": gh,
                "role": "admin",
                "source": ROLE_SOURCE_ENV_SEED,
            })
            logger.info("✅ [Startup] Seeded admin role for user %s", gh)
    except Exception as e:
        logger.warning("⚠️ [Startup] Roles seed failed (non-critical): %s", e)

    # Initialize services
    app.state.auth_service = AuthService(settings)
    app.state.github_app_auth_service = GitHubAppAuthService(settings)
    app.state.github_service = GitHubService(settings, app.state.github_app_auth_service)
    app.state.scanner_service = ScannerService(settings, app.state.github_service)
    app.state.ai_service = AIService(settings)
    app.state.notification_service = NotificationService(settings)

    # Slack roster: load last snapshot from GCS into memory (no Slack API; small JSON read).
    try:
        from services.slack_workspace_roster import hydrate_admin_cache_from_gcs

        if hydrate_admin_cache_from_gcs():
            logger.info("✅ [Startup] Slack roster restored from GCS")
        else:
            logger.info("ℹ️ [Startup] No Slack roster in GCS yet (will sync in background)")
    except Exception as e:
        logger.warning("⚠️ [Startup] Slack roster GCS hydrate failed (non-critical): %s", e)

    app.state.org_scan_service = OrgScanService(
        settings,
        app.state.github_service,
        app.state.scanner_service,
        app.state.notification_service,
    )
    app.state.analytics_service = AnalyticsService(
        settings=settings,
        github_service=app.state.github_service,
        auth_service=app.state.auth_service,
        scanner_service=app.state.scanner_service,
        org_scan_service=app.state.org_scan_service,
    )

    # Background jobs below (analytics collection, org-scan scheduler) rewrite shared GCS
    # state and assume a single writer. The bucket is shared, so they run only while this
    # process holds the background lease — see services/background_lease.py.
    # ENABLE_REMOTE_SOCKETS=false (typical local) skips the lease, those GitHub-backed
    # loops, and Slack Socket Mode so a laptop cannot race production.
    from services import background_lease

    remote_sockets = bool(settings.enable_remote_sockets)
    lease_task = None
    analytics_task = None
    org_scan_schedule_task = None
    slack_agent = None

    if remote_sockets:
        async def _lease_loop():
            while True:
                try:
                    await _asyncio.to_thread(background_lease.acquire_or_renew)
                except Exception as exc:
                    logger.warning("🔒 [Lease] renew failed: %s", exc)
                await _asyncio.sleep(background_lease.LEASE_RENEW_SECONDS)

        lease_task = _asyncio.create_task(_lease_loop())

        # Background analytics loop — checks every hour whether a collection is due.
        # collect_daily_analytics() has its own 6-hour cooldown so this is safe to
        # call frequently; it simply skips if not enough time has passed.
        async def _analytics_loop():
            # Small initial delay so the server is fully ready before first run.
            await _asyncio.sleep(10)
            while True:
                # Without the lease there is nothing to do; re-check soon rather than hourly, so
                # this instance picks the work up promptly when the holder goes away (and so a
                # cold start does not idle for an hour waiting on its own first acquisition).
                if not background_lease.holds_lease():
                    logger.debug(
                        "📊 [Analytics loop] Skipped — another instance holds the background lease"
                    )
                    await _asyncio.sleep(300)
                    continue
                try:
                    result = await app.state.analytics_service.collect_daily_analytics(force=False)
                    if result.get("status") not in ("skipped",):
                        logger.info("📊 [Analytics loop] %s", result)
                except Exception as exc:
                    logger.warning("📊 [Analytics loop] error: %s", exc)
                # Check again in 1 hour.
                await _asyncio.sleep(3600)

        analytics_task = _asyncio.create_task(_analytics_loop())

        async def _org_scan_schedule_loop():
            from services.org_scan_schedule import run_org_scan_scheduler_loop

            await run_org_scan_scheduler_loop(app.state.org_scan_service)

        org_scan_schedule_task = _asyncio.create_task(_org_scan_schedule_loop())
    else:
        logger.info(
            "ℹ️ [Startup] ENABLE_REMOTE_SOCKETS=false — Slack Socket Mode and "
            "GitHub background workers (lease / analytics / org-scan schedule) disabled"
        )

    async def _slack_roster_loop():
        """Refresh Slack users.list into GCS + memory on a timer (does not block HTTP)."""
        from services.slack_workspace_roster import sync_roster_from_slack

        await _asyncio.sleep(max(5, int(settings.slack_roster_initial_delay_sec)))
        while True:
            try:
                result = await sync_roster_from_slack(app.state.notification_service)
                if result.get("ok"):
                    logger.info(
                        "[Slack roster] synced %s users",
                        result.get("total"),
                    )
            except Exception as exc:
                logger.warning("[Slack roster] sync error: %s", exc)
            await _asyncio.sleep(max(60, int(settings.slack_roster_refresh_interval_sec)))

    slack_roster_task = _asyncio.create_task(_slack_roster_loop())

    # Slack agent: Socket Mode worker answering @mentions and DMs (needs bot + app tokens).
    if remote_sockets and settings.slack_app_token and settings.slack_bot_token:
        from services.slack_agent import SlackAgentService

        try:
            slack_agent = SlackAgentService(settings)
            await slack_agent.start()
            app.state.slack_agent = slack_agent
            logger.info("✅ [Startup] Slack agent connected (Socket Mode)")
        except Exception as e:
            logger.warning("⚠️ [Startup] Slack agent failed to start (non-critical): %s", e)
            slack_agent = None
    elif remote_sockets:
        logger.info("ℹ️ [Startup] SLACK_APP_TOKEN/SLACK_BOT_TOKEN not set — Slack agent disabled")

    yield

    # Shutdown — cancel background tasks cleanly.
    if slack_agent is not None:
        await slack_agent.stop()
    background_tasks = [
        t
        for t in (analytics_task, slack_roster_task, org_scan_schedule_task, lease_task)
        if t is not None
    ]
    for t in background_tasks:
        t.cancel()
    for t in background_tasks:
        try:
            await t
        except _asyncio.CancelledError:
            pass
    # Hand the background jobs over immediately rather than making the next instance
    # wait out the TTL.
    if remote_sockets:
        try:
            await _asyncio.to_thread(background_lease.release)
        except Exception as exc:
            logger.warning("🔒 [Lease] release failed: %s", exc)


app = FastAPI(
    title="DependOnMe API",
    description="Backend API for automated GitHub security issue management",
    version=_BACKEND_VERSION,
    lifespan=lifespan,
    redirect_slashes=False,  # Prevent 307 redirects that lose Authorization header
    # The interactive API docs and schema are only served in DEBUG.
    docs_url="/docs" if get_settings().debug else None,
    redoc_url=None,
    openapi_url="/openapi.json" if get_settings().debug else None,
)


# Configure CORS
settings = get_settings()
# Log CORS origins for debugging
logger.info(f"🌐 [CORS] Configuring CORS with origins: {settings.cors_origins}")
logger.info(f"🌐 [CORS] CORS origins type: {type(settings.cors_origins)}, count: {len(settings.cors_origins) if isinstance(settings.cors_origins, list) else 'N/A'}")
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# Include Routers
app.include_router(auth.router, prefix="/api/auth", tags=["Authentication"])
app.include_router(repos.router, prefix="/api/repos", tags=["Repositories"])
app.include_router(issues.router, prefix="/api/issues", tags=["Issues"])
app.include_router(subscriptions.router, prefix="/api/subscriptions", tags=["Subscriptions"])
app.include_router(admin.router, prefix="/api/admin", tags=["Admin"])
app.include_router(
    stale_repos.admin_router, prefix="/api/admin/stale-repos", tags=["Stale repositories"]
)
app.include_router(analytics_router_module.router, prefix="/api/analytics", tags=["Analytics"])


# Global exception handler to ensure CORS headers are always sent, even on errors
@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception):
    """Log unhandled exceptions with a reference id; return only that id to the client."""
    import uuid

    error_id = uuid.uuid4().hex[:12]
    logger.exception(
        "Unhandled exception [%s] on %s %s", error_id, request.method, request.url.path, exc_info=exc
    )
    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content={"detail": f"Internal server error (reference {error_id})"},
    )


_STORAGE_CHECK_TTL_SEC = 30.0
_storage_check: dict = {"at": 0.0, "ok": False}


def _check_storage() -> bool:
    """True when the data bucket is configured and an object listing succeeds."""
    from models.json_store import _get_gcs_bucket

    try:
        bucket = _get_gcs_bucket()
        next(iter(bucket.client.list_blobs(bucket, prefix="data/", max_results=1)), None)
        return True
    except Exception as exc:
        logger.warning("[Health] Storage check failed: %s", exc)
        return False


@app.get("/api/health", response_model=HealthResponse)
async def health_check() -> HealthResponse:
    """Check the health of the API and its dependencies."""
    import asyncio as _asyncio
    import time as _time

    settings = get_settings()

    now = _time.monotonic()
    if now - _storage_check["at"] > _STORAGE_CHECK_TTL_SEC:
        _storage_check["ok"] = await _asyncio.to_thread(_check_storage)
        _storage_check["at"] = now
    storage_connected = _storage_check["ok"]

    github_configured = bool(settings.github_client_id and settings.github_client_secret)
    slack_configured = bool(settings.slack_client_id and settings.slack_client_secret)

    if not storage_connected:
        status = "degraded"
    elif github_configured:
        status = "healthy"
    else:
        status = "partial"

    return HealthResponse(
        status=status,
        storage_connected=storage_connected,
        github_configured=github_configured,
        slack_configured=slack_configured,
        ai_configured=settings.ai_configured,
    )


@app.get("/")
async def root():
    """Root endpoint."""
    return {"message": "DependOnMe API", "docs": "/docs"}


@app.get("/api/config/public")
async def get_public_config():
    """Public, unauthenticated branding and schedule settings for the frontend."""
    settings = get_settings()
    return {
        "bot_name": settings.bot_name,
        "org_display_name": settings.org_display_name,
        "project_url": settings.project_url,
        "schedule_timezone": settings.schedule_timezone,
    }


@app.get("/api/version")
async def get_version():
    """Get API version information."""
    from version import BACKEND_VERSION
    
    return {
        "backend": BACKEND_VERSION
    }


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("main:app", host="0.0.0.0", port=8000, reload=True)