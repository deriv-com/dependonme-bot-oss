"""Admin logins pinned to GitHub accounts, session revocation on logout, and rate limits."""

import asyncio
import time
from types import SimpleNamespace

import pytest
from fastapi import HTTPException

import deps
from config import Settings
from services import identity_pins, rate_limit
from services.auth_service import AuthService


class _MemoryDoc:
    """In-memory stand-in for the identity-pin DocumentStore."""

    def __init__(self):
        self.data = {}

    def get(self):
        return dict(self.data)

    def update(self, mutator):
        self.data = mutator(dict(self.data))
        return dict(self.data)


@pytest.fixture
def pins(monkeypatch):
    store = _MemoryDoc()
    monkeypatch.setattr(identity_pins, "_pins_store", store)
    return store


@pytest.fixture
def settings(monkeypatch):
    s = SimpleNamespace(ADMIN_USERS=["alice"], super_admin_github_logins=["svc-bot"])
    monkeypatch.setattr("config.get_settings", lambda: s)
    return s


# --- identity pins -------------------------------------------------------------------------


def test_first_account_claims_the_login_and_others_are_refused(pins):
    assert identity_pins.login_matches_pinned({"github_username": "Alice", "github_id": 1}, ["alice"])
    assert pins.data == {"alice": "1"}
    # Same login, different GitHub account (the original was renamed and the name re-registered).
    assert not identity_pins.login_matches_pinned({"github_username": "alice", "github_id": 2}, ["alice"])
    assert identity_pins.login_matches_pinned({"github_username": "alice", "github_id": 1}, ["alice"])


def test_unlisted_login_or_missing_id_never_matches(pins):
    assert not identity_pins.login_matches_pinned({"github_username": "bob", "github_id": 3}, ["alice"])
    assert not identity_pins.login_matches_pinned({"github_username": "alice"}, ["alice"])
    assert pins.data == {}


def test_unreadable_pin_store_fails_closed(monkeypatch):
    class _Broken:
        def get(self):
            raise RuntimeError("storage down")

    monkeypatch.setattr(identity_pins, "_pins_store", _Broken())
    assert not identity_pins.login_matches_pinned({"github_username": "alice", "github_id": 1}, ["alice"])


def test_configured_admin_role_requires_the_pinned_account(pins, settings, monkeypatch):
    monkeypatch.setattr(deps.roles_store, "find_one", lambda **kw: None)
    assert deps.get_user_role({"id": "u1", "github_username": "alice", "github_id": 1}) == "admin"
    assert deps.get_user_role({"id": "u2", "github_username": "alice", "github_id": 2}) == "user"


def test_login_only_caller_resolves_to_the_dashboard_account(pins, settings, monkeypatch):
    rows = {"alice": {"id": "u1", "github_username": "alice", "github_id": 1}}
    monkeypatch.setattr(deps.roles_store, "find_one", lambda **kw: None)
    monkeypatch.setattr(deps.users_store, "find_one", lambda github_username: rows.get(github_username))
    monkeypatch.setattr(deps.users_store, "get_by_id", lambda uid: None)
    assert deps.get_user_role({"github_username": "alice"}) == "admin"
    # No dashboard account for the login: no elevated role.
    assert deps.get_user_role({"github_username": "mallory"}) == "user"


def test_super_admin_requires_the_pinned_account(pins, settings, monkeypatch):
    rows = {"svc-bot": {"id": "s1", "github_username": "svc-bot", "github_id": 10}}
    monkeypatch.setattr(deps.users_store, "find_one", lambda github_username: rows.get(github_username))
    monkeypatch.setattr(deps.users_store, "get_by_id", lambda uid: None)
    assert deps.is_super_admin_user({"github_username": "svc-bot"})
    assert not deps.is_super_admin_user({"github_username": "svc-bot", "github_id": 99})
    assert not deps.is_super_admin_user({"github_username": "someone-else", "github_id": 10})


# --- session revocation --------------------------------------------------------------------


def _auth_service():
    return AuthService(Settings(_env_file=None, secret_key="s" * 32, encryption_key="e" * 32))


def test_logout_ends_earlier_sessions(monkeypatch):
    svc = _auth_service()
    user = {"id": "u1", "github_access_token": None}
    monkeypatch.setattr(deps, "get_auth_service", lambda: svc)
    monkeypatch.setattr(deps.users_store, "get_by_id", lambda uid: dict(user))

    token, _ = svc.create_session_token("u1", "alice")
    creds = SimpleNamespace(credentials=token)
    assert asyncio.run(deps.get_current_user(credentials=creds, request=None))["id"] == "u1"

    user["sessions_valid_after"] = int(time.time()) + 1  # logout after the token was issued
    with pytest.raises(HTTPException) as err:
        asyncio.run(deps.get_current_user(credentials=creds, request=None))
    assert err.value.status_code == 401
    assert asyncio.run(deps.get_optional_user(credentials=creds)) is None


def test_logout_endpoint_records_the_cutoff(monkeypatch):
    from routers import auth as auth_router

    updates = {}
    monkeypatch.setattr(auth_router.users_store, "update", lambda uid, data: updates.update({uid: data}))
    before = int(time.time())
    asyncio.run(auth_router.logout(current_user={"id": "u1"}))
    assert updates["u1"]["sessions_valid_after"] >= before


# --- rate limits ---------------------------------------------------------------------------


def test_sliding_window_limits_and_recovers(monkeypatch):
    limiter = rate_limit.SlidingWindowLimiter()
    clock = [1000.0]
    monkeypatch.setattr(rate_limit.time, "monotonic", lambda: clock[0])
    assert limiter.hit("k", 2) is None
    assert limiter.hit("k", 2) is None
    assert limiter.hit("k", 2) is not None
    assert limiter.hit("other", 2) is None  # per key
    clock[0] += rate_limit.WINDOW_SEC
    assert limiter.hit("k", 2) is None


def test_zero_limit_disables():
    assert all(rate_limit.SlidingWindowLimiter().hit("k", 0) is None for _ in range(100))


def test_api_dependency_returns_429(monkeypatch):
    monkeypatch.setattr(
        "config.get_settings",
        lambda: SimpleNamespace(rate_limit_ai_per_hour=1, rate_limit_scan_per_hour=0),
    )
    dep = rate_limit.rate_limited("ai")
    asyncio.run(dep(current_user={"id": "u1"}))
    with pytest.raises(HTTPException) as err:
        asyncio.run(dep(current_user={"id": "u1"}))
    assert err.value.status_code == 429 and "Retry-After" in err.value.headers
    asyncio.run(dep(current_user={"id": "u2"}))  # other users unaffected
    scan = rate_limit.rate_limited("scan")
    for _ in range(5):
        asyncio.run(scan(current_user={"id": "u1"}))  # 0 = unlimited


def test_ai_endpoints_carry_the_limit():
    import inspect

    from routers import issues, repos

    # Walk each router's own routes and read the endpoints' declared Depends() defaults:
    # newer FastAPI no longer copies included routes into app.routes.
    limited = set()
    for prefix, router in (("/api/issues", issues.router), ("/api/repos", repos.router)):
        for route in router.routes:
            for param in inspect.signature(route.endpoint).parameters.values():
                dependency = getattr(param.default, "dependency", None)
                if getattr(dependency, "__qualname__", "").startswith("rate_limited"):
                    limited.add((prefix + route.path, tuple(sorted(route.methods))))
    assert ("/api/issues/{issue_id}/fix", ("POST",)) in limited
    assert ("/api/issues/{issue_id}/analyze-dismiss", ("POST",)) in limited
    assert ("/api/repos/{repository_id}/bulk-fix-generate", ("POST",)) in limited
    assert ("/api/repos/{owner}/{repo}/scan", ("POST",)) in limited


def test_slack_turns_are_limited(monkeypatch):
    from services import slack_agent as agent

    monkeypatch.setattr(
        "config.get_settings", lambda: SimpleNamespace(rate_limit_slack_turns_per_hour=1)
    )
    posts = []

    class _Client:
        async def chat_postMessage(self, **kw):
            posts.append(kw)
            return {"ts": "1"}

        async def chat_startStream(self, **kw):
            raise RuntimeError("stop here")

    svc = agent.SlackAgentService.__new__(agent.SlackAgentService)
    svc._bolt_app = SimpleNamespace(client=_Client())
    svc._team_id = "T1"

    async def _answer(*a, **kw):
        return "ok"

    monkeypatch.setattr(svc, "_answer", _answer, raising=False)
    event = {"user": "U00000001"}
    # First turn passes the limit check (and then proceeds into answering, which may fail here).
    try:
        asyncio.run(svc._deliver_answer("C1", "1.0", event, "hi"))
    except Exception:
        pass
    posts.clear()
    asyncio.run(svc._deliver_answer("C1", "1.0", event, "hi again"))
    assert len(posts) == 1 and "hourly limit" in posts[0]["text"]
