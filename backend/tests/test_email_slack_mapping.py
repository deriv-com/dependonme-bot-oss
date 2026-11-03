"""Email matching writes the same maintainer_slack_mappings rows the admin page uses."""

import asyncio
import contextlib
from datetime import datetime, timedelta, timezone

import pytest

from services.email_slack_mapping import (
    ATTEMPT_SKIP_DAYS,
    SlackEmailMappingError,
    match_unmapped_maintainers,
    maybe_match_maintainers_by_email,
)
from services.maintainer_slack_mapping import mapping_record_id


class _MemoryDocStore:
    def __init__(self, initial=None):
        self.doc = dict(initial or {})

    def get(self):
        return dict(self.doc)

    def set(self, doc):
        self.doc.clear()
        self.doc.update(doc)

    def patch(self, updates):
        self.doc.update(updates)
        return dict(self.doc)


def _patch_attempts_store(mapping_mod, json_store_mod, store: _MemoryDocStore):
    original = json_store_mod.maintainer_email_match_attempts_store
    json_store_mod.maintainer_email_match_attempts_store = store
    return original


def test_existing_and_inactive_mappings_are_left_alone():
    import models.json_store as json_store
    import services.email_slack_mapping as mapping
    import services.maintainer_slack_mapping as store

    saved = []
    lookups = []
    attempts = _MemoryDocStore()
    originals = (
        store.maintainer_counts_and_display,
        store.find_mapping,
        store.upsert_mapping,
        mapping._one_repo_per_login,
    )
    original_attempts = _patch_attempts_store(mapping, json_store, attempts)

    def counts_and_display():
        return (
            {"ada": 2, "bee": 1, "quiet": 1},
            {"ada": "Ada", "bee": "Bee", "quiet": "quiet"},
        )

    def find_mapping(key):
        if key == "ada":
            return {"id": mapping_record_id("ada"), "slack_user_id": "U_ADA", "inactive": False}
        if key == "quiet":
            return {"id": mapping_record_id("quiet"), "slack_user_id": "", "inactive": True}
        return None

    def upsert_mapping(login, slack_user):
        saved.append((login, slack_user))
        return {"record": {"id": mapping_record_id(login.lower())}}

    store.maintainer_counts_and_display = counts_and_display
    store.find_mapping = find_mapping
    store.upsert_mapping = upsert_mapping

    class Github:
        async def get_org_scan_token(self, org):
            return "ghs_test"

        async def get_public_user_email(self, login, token):
            return "bee@example.com"

        async def latest_commit_identity(self, owner, repo, token, author=None):
            return None

    class Notify:
        def _resolve_slack_bot_token(self):
            return "xoxb-test", None

        async def lookup_slack_user_by_email(self, token, email):
            lookups.append(email)
            return {
                "id": "U_BEE",
                "name": "bee",
                "display_name": "Bee Chen",
                "real_name": "Bee Chen",
                "profile_image": "https://example.test/bee.png",
            }, None

    class Scan:
        notification_service = Notify()
        github_service = Github()
        settings = type("S", (), {"org_scan_github_orgs": ["acme"]})()

    mapping._one_repo_per_login = lambda: {"bee": "acme/web-app"}
    try:
        summary = asyncio.run(match_unmapped_maintainers(Scan()))
    finally:
        (
            store.maintainer_counts_and_display,
            store.find_mapping,
            store.upsert_mapping,
            mapping._one_repo_per_login,
        ) = originals
        json_store.maintainer_email_match_attempts_store = original_attempts

    assert summary["already_mapped"] == 2
    assert summary["mapped"] == 1
    assert summary["pending_left"] == 0
    assert lookups == ["bee@example.com"]
    login, slack_user = saved[0]
    assert login == "Bee"
    assert slack_user["id"] == "U_BEE"
    assert slack_user["name"] == "bee"
    assert slack_user["profile_image"].endswith("bee.png")
    assert "email" not in slack_user
    assert "bee" not in (attempts.doc.get("by_login") or {})


def test_daily_pass_runs_once():
    import services.email_slack_mapping as mapping

    progress = {}
    calls = []

    class Store:
        def get(self):
            return dict(progress)

        def set(self, doc):
            progress.clear()
            progress.update(doc)

    async def fake_match(_service):
        calls.append("match")
        return {"mapped": 1, "already_mapped": 0, "no_email": 0, "slack_miss": 0, "stopped": 0}

    mapping.maintainer_email_match_store = Store()
    # maybe_match imports the store inside the function from models.json_store.
    import models.json_store as json_store

    original = json_store.maintainer_email_match_store
    json_store.maintainer_email_match_store = Store()
    original_match = mapping.match_unmapped_maintainers
    mapping.match_unmapped_maintainers = fake_match
    try:
        first = asyncio.run(maybe_match_maintainers_by_email(object()))
        second = asyncio.run(maybe_match_maintainers_by_email(object()))
    finally:
        json_store.maintainer_email_match_store = original
        mapping.match_unmapped_maintainers = original_match

    assert first["mapped"] == 1
    assert second == {"skipped": "done_today"}
    assert calls == ["match"]
    assert progress["completed"] is True
    assert set(progress["summary"]) >= {"mapped", "already_mapped", "no_email", "slack_miss"}


def test_missing_bot_token_raises():
    class Notify:
        def _resolve_slack_bot_token(self):
            return None, "missing"

    class Scan:
        notification_service = Notify()
        github_service = object()

    with pytest.raises(SlackEmailMappingError) as raised:
        asyncio.run(match_unmapped_maintainers(Scan()))

    assert "SLACK_BOT_TOKEN" in raised.value.detail
    assert "users:read.email" in raised.value.detail


def test_interactive_limit_leaves_pending():
    import models.json_store as json_store
    import services.email_slack_mapping as mapping
    import services.maintainer_slack_mapping as store

    saved = []
    attempts = _MemoryDocStore()
    originals = (
        store.maintainer_counts_and_display,
        store.find_mapping,
        store.upsert_mapping,
        mapping._one_repo_per_login,
    )
    original_attempts = _patch_attempts_store(mapping, json_store, attempts)

    def counts_and_display():
        return (
            {"ada": 1, "bee": 1, "cat": 1},
            {"ada": "Ada", "bee": "Bee", "cat": "Cat"},
        )

    store.maintainer_counts_and_display = counts_and_display
    store.find_mapping = lambda _key: None
    store.upsert_mapping = lambda login, slack_user: saved.append((login, slack_user))
    mapping._one_repo_per_login = lambda: {}

    class Github:
        async def get_org_scan_token(self, org):
            return "ghs_test"

        async def get_public_user_email(self, login, token):
            return f"{login.lower()}@example.com"

        async def latest_commit_identity(self, owner, repo, token, author=None):
            return None

    class Notify:
        def _resolve_slack_bot_token(self):
            return "xoxb-test", None

        async def lookup_slack_user_by_email(self, token, email):
            return {
                "id": "U_ONE",
                "name": "one",
                "display_name": "One",
                "real_name": "One",
                "profile_image": "",
            }, None

    class Scan:
        notification_service = Notify()
        github_service = Github()
        settings = type("S", (), {"org_scan_github_orgs": ["acme"]})()

    try:
        summary = asyncio.run(match_unmapped_maintainers(Scan(), limit=1))
    finally:
        (
            store.maintainer_counts_and_display,
            store.find_mapping,
            store.upsert_mapping,
            mapping._one_repo_per_login,
        ) = originals
        json_store.maintainer_email_match_attempts_store = original_attempts

    assert summary["mapped"] == 1
    assert summary["pending_left"] == 2
    assert len(saved) == 1
    assert saved[0][0] == "Ada"


def test_no_email_and_slack_miss_skip_for_seven_days_untried_first():
    import models.json_store as json_store
    import services.email_slack_mapping as mapping
    import services.maintainer_slack_mapping as store

    looked_up = []
    attempts = _MemoryDocStore()
    originals = (
        store.maintainer_counts_and_display,
        store.find_mapping,
        store.upsert_mapping,
        mapping._one_repo_per_login,
    )
    original_attempts = _patch_attempts_store(mapping, json_store, attempts)

    def counts_and_display():
        return (
            {"ada": 1, "bee": 1, "cat": 1},
            {"ada": "Ada", "bee": "Bee", "cat": "Cat"},
        )

    store.maintainer_counts_and_display = counts_and_display
    store.find_mapping = lambda _key: None
    store.upsert_mapping = lambda login, slack_user: None
    mapping._one_repo_per_login = lambda: {}

    class Github:
        async def get_org_scan_token(self, org):
            return "ghs_test"

        async def get_public_user_email(self, login, token):
            if login.lower() == "ada":
                return None
            return f"{login.lower()}@example.com"

        async def latest_commit_identity(self, owner, repo, token, author=None):
            return None

    class Notify:
        def _resolve_slack_bot_token(self):
            return "xoxb-test", None

        async def lookup_slack_user_by_email(self, token, email):
            looked_up.append(email)
            if email.startswith("bee@"):
                return None, None
            return {
                "id": "U_CAT",
                "name": "cat",
                "display_name": "Cat",
                "real_name": "Cat",
                "profile_image": "",
            }, None

    class Scan:
        notification_service = Notify()
        github_service = Github()
        settings = type("S", (), {"org_scan_github_orgs": ["acme"]})()

    try:
        first = asyncio.run(match_unmapped_maintainers(Scan(), limit=2))
        assert first["no_email"] == 1
        assert first["slack_miss"] == 1
        assert first["mapped"] == 0
        assert first["pending_left"] == 1
        assert set((attempts.doc.get("by_login") or {})) == {"ada", "bee"}

        looked_up.clear()
        second = asyncio.run(match_unmapped_maintainers(Scan(), limit=2))
    finally:
        (
            store.maintainer_counts_and_display,
            store.find_mapping,
            store.upsert_mapping,
            mapping._one_repo_per_login,
        ) = originals
        json_store.maintainer_email_match_attempts_store = original_attempts

    assert second["skipped_cooldown"] == 2
    assert second["mapped"] == 1
    assert second["pending_left"] == 0
    assert looked_up == ["cat@example.com"]


def test_missing_scope_records_nothing_and_keeps_login_eligible():
    import models.json_store as json_store
    import services.email_slack_mapping as mapping
    import services.maintainer_slack_mapping as store

    lookups = []
    attempts = _MemoryDocStore()
    originals = (
        store.maintainer_counts_and_display,
        store.find_mapping,
        store.upsert_mapping,
        mapping._one_repo_per_login,
    )
    original_attempts = _patch_attempts_store(mapping, json_store, attempts)

    store.maintainer_counts_and_display = lambda: ({"ada": 1}, {"ada": "Ada"})
    store.find_mapping = lambda _key: None
    store.upsert_mapping = lambda login, slack_user: None
    mapping._one_repo_per_login = lambda: {}

    class Github:
        async def get_org_scan_token(self, org):
            return "ghs_test"

        async def get_public_user_email(self, login, token):
            return "ada@example.com"

        async def latest_commit_identity(self, owner, repo, token, author=None):
            return None

    class Notify:
        def _resolve_slack_bot_token(self):
            return "xoxb-test", None

        async def lookup_slack_user_by_email(self, token, email):
            lookups.append(email)
            return None, "missing_scope"

    class Scan:
        notification_service = Notify()
        github_service = Github()
        settings = type("S", (), {"org_scan_github_orgs": ["acme"]})()

    try:
        first = asyncio.run(match_unmapped_maintainers(Scan(), limit=1))
        assert first["stopped"] == 1
        assert first["pending_left"] == 1
        assert attempts.doc.get("by_login") in (None, {})

        second = asyncio.run(match_unmapped_maintainers(Scan(), limit=1))
    finally:
        (
            store.maintainer_counts_and_display,
            store.find_mapping,
            store.upsert_mapping,
            mapping._one_repo_per_login,
        ) = originals
        json_store.maintainer_email_match_attempts_store = original_attempts

    assert second["stopped"] == 1
    assert lookups == ["ada@example.com", "ada@example.com"]


def test_cooldown_expires_after_seven_days():
    import models.json_store as json_store
    import services.email_slack_mapping as mapping
    import services.maintainer_slack_mapping as store

    lookups = []
    old = (datetime.now(timezone.utc) - timedelta(days=ATTEMPT_SKIP_DAYS, hours=1)).isoformat()
    attempts = _MemoryDocStore({"by_login": {"ada": {"reason": "no_email", "at": old}}})
    originals = (
        store.maintainer_counts_and_display,
        store.find_mapping,
        store.upsert_mapping,
        mapping._one_repo_per_login,
    )
    original_attempts = _patch_attempts_store(mapping, json_store, attempts)

    store.maintainer_counts_and_display = lambda: ({"ada": 1}, {"ada": "Ada"})
    store.find_mapping = lambda _key: None
    store.upsert_mapping = lambda login, slack_user: None
    mapping._one_repo_per_login = lambda: {}

    class Github:
        async def get_org_scan_token(self, org):
            return "ghs_test"

        async def get_public_user_email(self, login, token):
            return "ada@example.com"

        async def latest_commit_identity(self, owner, repo, token, author=None):
            return None

    class Notify:
        def _resolve_slack_bot_token(self):
            return "xoxb-test", None

        async def lookup_slack_user_by_email(self, token, email):
            lookups.append(email)
            return {
                "id": "U_ADA",
                "name": "ada",
                "display_name": "Ada",
                "real_name": "Ada",
                "profile_image": "",
            }, None

    class Scan:
        notification_service = Notify()
        github_service = Github()
        settings = type("S", (), {"org_scan_github_orgs": ["acme"]})()

    try:
        summary = asyncio.run(match_unmapped_maintainers(Scan(), limit=1))
    finally:
        (
            store.maintainer_counts_and_display,
            store.find_mapping,
            store.upsert_mapping,
            mapping._one_repo_per_login,
        ) = originals
        json_store.maintainer_email_match_attempts_store = original_attempts

    assert summary["mapped"] == 1
    assert summary["skipped_cooldown"] == 0
    assert lookups == ["ada@example.com"]
    assert "ada" not in (attempts.doc.get("by_login") or {})


def test_pending_left_excludes_cooldown_rows():
    import models.json_store as json_store
    import services.email_slack_mapping as mapping
    import services.maintainer_slack_mapping as store

    recent = datetime.now(timezone.utc).isoformat()
    attempts = _MemoryDocStore(
        {
            "by_login": {
                "ada": {"reason": "no_email", "at": recent},
                "bee": {"reason": "slack_miss", "at": recent},
            }
        }
    )
    originals = (
        store.maintainer_counts_and_display,
        store.find_mapping,
        store.upsert_mapping,
        mapping._one_repo_per_login,
    )
    original_attempts = _patch_attempts_store(mapping, json_store, attempts)

    store.maintainer_counts_and_display = lambda: (
        {"ada": 1, "bee": 1, "cat": 1, "dot": 1},
        {"ada": "Ada", "bee": "Bee", "cat": "Cat", "dot": "Dot"},
    )
    store.find_mapping = lambda _key: None
    store.upsert_mapping = lambda login, slack_user: None
    mapping._one_repo_per_login = lambda: {}

    class Github:
        async def get_org_scan_token(self, org):
            return "ghs_test"

        async def get_public_user_email(self, login, token):
            return f"{login.lower()}@example.com"

        async def latest_commit_identity(self, owner, repo, token, author=None):
            return None

    class Notify:
        def _resolve_slack_bot_token(self):
            return "xoxb-test", None

        async def lookup_slack_user_by_email(self, token, email):
            return {
                "id": "U_X",
                "name": "x",
                "display_name": "X",
                "real_name": "X",
                "profile_image": "",
            }, None

    class Scan:
        notification_service = Notify()
        github_service = Github()
        settings = type("S", (), {"org_scan_github_orgs": ["acme"]})()

    try:
        summary = asyncio.run(match_unmapped_maintainers(Scan(), limit=1))
    finally:
        (
            store.maintainer_counts_and_display,
            store.find_mapping,
            store.upsert_mapping,
            mapping._one_repo_per_login,
        ) = originals
        json_store.maintainer_email_match_attempts_store = original_attempts

    assert summary["skipped_cooldown"] == 2
    assert summary["mapped"] == 1
    # Only cat + dot were eligible; one processed → one left.
    assert summary["pending_left"] == 1


def test_ratelimited_lookup_records_nothing_and_retries():
    import models.json_store as json_store
    import services.email_slack_mapping as mapping
    import services.maintainer_slack_mapping as store

    lookups = []
    attempts = _MemoryDocStore()
    originals = (
        store.maintainer_counts_and_display,
        store.find_mapping,
        store.upsert_mapping,
        mapping._one_repo_per_login,
    )
    original_attempts = _patch_attempts_store(mapping, json_store, attempts)

    store.maintainer_counts_and_display = lambda: ({"ada": 1}, {"ada": "Ada"})
    store.find_mapping = lambda _key: None
    store.upsert_mapping = lambda login, slack_user: None
    mapping._one_repo_per_login = lambda: {}

    class Github:
        async def get_org_scan_token(self, org):
            return "ghs_test"

        async def get_public_user_email(self, login, token):
            return "ada@example.com"

        async def latest_commit_identity(self, owner, repo, token, author=None):
            return None

    class Notify:
        def _resolve_slack_bot_token(self):
            return "xoxb-test", None

        async def lookup_slack_user_by_email(self, token, email):
            lookups.append(email)
            return None, "ratelimited"

    class Scan:
        notification_service = Notify()
        github_service = Github()
        settings = type("S", (), {"org_scan_github_orgs": ["acme"]})()

    try:
        first = asyncio.run(match_unmapped_maintainers(Scan(), limit=1))
        assert first["lookup_error"] == 1
        assert first["slack_miss"] == 0
        assert first["stopped"] == 0
        assert attempts.doc.get("by_login") in (None, {})

        second = asyncio.run(match_unmapped_maintainers(Scan(), limit=1))
    finally:
        (
            store.maintainer_counts_and_display,
            store.find_mapping,
            store.upsert_mapping,
            mapping._one_repo_per_login,
        ) = originals
        json_store.maintainer_email_match_attempts_store = original_attempts

    assert second["lookup_error"] == 1
    assert lookups == ["ada@example.com", "ada@example.com"]
    assert attempts.doc.get("by_login") in (None, {})


def test_invalid_auth_stops_and_records_nothing():
    import models.json_store as json_store
    import services.email_slack_mapping as mapping
    import services.maintainer_slack_mapping as store

    lookups = []
    attempts = _MemoryDocStore()
    originals = (
        store.maintainer_counts_and_display,
        store.find_mapping,
        store.upsert_mapping,
        mapping._one_repo_per_login,
    )
    original_attempts = _patch_attempts_store(mapping, json_store, attempts)

    store.maintainer_counts_and_display = lambda: (
        {"ada": 1, "bee": 1},
        {"ada": "Ada", "bee": "Bee"},
    )
    store.find_mapping = lambda _key: None
    store.upsert_mapping = lambda login, slack_user: None
    mapping._one_repo_per_login = lambda: {}

    class Github:
        async def get_org_scan_token(self, org):
            return "ghs_test"

        async def get_public_user_email(self, login, token):
            return f"{login.lower()}@example.com"

        async def latest_commit_identity(self, owner, repo, token, author=None):
            return None

    class Notify:
        def _resolve_slack_bot_token(self):
            return "xoxb-test", None

        async def lookup_slack_user_by_email(self, token, email):
            lookups.append(email)
            return None, "invalid_auth"

    class Scan:
        notification_service = Notify()
        github_service = Github()
        settings = type("S", (), {"org_scan_github_orgs": ["acme"]})()

    seen = []
    try:
        summary = asyncio.run(
            match_unmapped_maintainers(
                Scan(),
                limit=2,
                on_progress=lambda login, counts: seen.append((login, counts["stopped"])),
            )
        )
    finally:
        (
            store.maintainer_counts_and_display,
            store.find_mapping,
            store.upsert_mapping,
            mapping._one_repo_per_login,
        ) = originals
        json_store.maintainer_email_match_attempts_store = original_attempts

    assert summary["stopped"] == 1
    assert summary["stop_reason"] == "invalid_auth"
    assert seen[0] == ("Ada", 0)
    assert seen[-1] == ("Ada", 1)
    assert summary["lookup_error"] == 0
    assert summary["slack_miss"] == 0
    assert summary["pending_left"] == 2
    assert lookups == ["ada@example.com"]
    assert attempts.doc.get("by_login") in (None, {})


def test_match_by_email_route_is_not_captured_as_a_login():
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    from deps import get_admin_user, get_org_scan_service
    from routers.admin import router

    app = FastAPI()
    app.include_router(router, prefix="/api/admin")
    app.dependency_overrides[get_admin_user] = lambda: {"id": "admin"}
    app.dependency_overrides[get_org_scan_service] = lambda: None
    client = TestClient(app)

    for path in (
        "/api/admin/maintainer-slack-mappings/match-by-email",
        "/api/admin/maintainer-slack-mappings/match-by-email/",
    ):
        response = client.post(path)
        assert response.status_code == 503, response.text
        assert response.json()["detail"] == "Organization scan is not available."


def test_match_by_email_status_route_is_not_captured_as_a_login(monkeypatch):
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    from deps import get_admin_user
    from routers.admin import router

    monkeypatch.setattr(
        "services.email_slack_mapping.email_match_job_status",
        lambda: {
            "running": True,
            "current_login": "Ada",
            "error": None,
            "summary": {"mapped": 1},
        },
    )
    app = FastAPI()
    app.include_router(router, prefix="/api/admin")
    app.dependency_overrides[get_admin_user] = lambda: {"id": "admin"}
    client = TestClient(app)

    for path in (
        "/api/admin/maintainer-slack-mappings/match-by-email",
        "/api/admin/maintainer-slack-mappings/match-by-email/",
    ):
        response = client.get(path)
        assert response.status_code == 200, response.text
        body = response.json()
        assert body["running"] is True
        assert body["current_login"] == "Ada"


def _use_job_store(mapping, json_store, store: _MemoryDocStore):
    original = json_store.maintainer_email_match_job_store
    json_store.maintainer_email_match_job_store = store
    mapping._job_task = None
    return original


def test_start_without_a_token_does_not_mark_a_job_running():
    import models.json_store as json_store
    import services.email_slack_mapping as mapping

    job = _MemoryDocStore()
    original = _use_job_store(mapping, json_store, job)

    class Notify:
        def _resolve_slack_bot_token(self):
            return None, "missing"

    class Scan:
        notification_service = Notify()
        github_service = object()

    try:
        with pytest.raises(SlackEmailMappingError):
            asyncio.run(mapping.start_email_match_job(Scan()))
    finally:
        json_store.maintainer_email_match_job_store = original
        mapping._job_task = None

    assert job.doc.get("running") is not True


def test_second_start_waits_on_the_running_job_and_reports_the_login():
    import models.json_store as json_store
    import services.email_slack_mapping as mapping

    job = _MemoryDocStore()
    original_store = _use_job_store(mapping, json_store, job)
    original_match = mapping.match_unmapped_maintainers
    calls = {"n": 0}
    release = asyncio.Event()

    class Notify:
        def _resolve_slack_bot_token(self):
            return "xoxb-test", None

    class Scan:
        notification_service = Notify()
        github_service = object()

    async def fake_match(_service, *, limit=80, on_progress=None):
        calls["n"] += 1
        if on_progress:
            counts = mapping._empty_counts()
            counts["mapped"] = 1
            on_progress("Ada", counts)
        await release.wait()
        summary = mapping._empty_counts()
        summary["mapped"] = 1
        summary["pending_left"] = 4
        return summary

    mapping.match_unmapped_maintainers = fake_match

    async def scenario():
        try:
            first = await mapping.start_email_match_job(Scan())
            assert first["started"] is True
            assert first["running"] is True
            await asyncio.sleep(0)
            assert job.doc.get("current_login") == "Ada"
            assert job.doc["summary"]["mapped"] == 1
            second = await mapping.start_email_match_job(Scan())
            assert second["started"] is False
            assert second["running"] is True
            assert second["current_login"] == "Ada"
            assert calls["n"] == 1
            release.set()
            task = mapping._job_task
            assert task is not None
            await task
            assert job.doc["running"] is False
            assert job.doc["current_login"] is None
            assert job.doc["summary"]["mapped"] == 1
            assert job.doc["summary"]["pending_left"] == 4
            assert job.doc["error"] is None
        finally:
            task = mapping._job_task
            if task is not None and not task.done():
                release.set()
                task.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await task
            mapping._job_task = None

    try:
        asyncio.run(scenario())
    finally:
        json_store.maintainer_email_match_job_store = original_store
        mapping.match_unmapped_maintainers = original_match
        mapping._job_task = None


def test_restarted_process_clears_a_running_email_match(monkeypatch):
    import models.json_store as json_store
    import services.email_slack_mapping as mapping

    job = _MemoryDocStore(
        {
            "running": True,
            "current_login": "Ada",
            "updated_at": datetime.now(timezone.utc).isoformat(),
            "error": None,
            "summary": mapping._empty_counts(),
        }
    )
    original = _use_job_store(mapping, json_store, job)
    monkeypatch.setattr(mapping, "_multi_instance", lambda: False)
    try:
        status = mapping.email_match_job_status()
    finally:
        json_store.maintainer_email_match_job_store = original
        mapping._job_task = None

    assert status["running"] is False
    assert status["current_login"] is None
    assert "stopped before it finished" in status["error"]


def test_another_instance_keeps_a_fresh_email_match_running(monkeypatch):
    import models.json_store as json_store
    import services.email_slack_mapping as mapping

    job = _MemoryDocStore(
        {
            "running": True,
            "current_login": "Bee",
            "updated_at": datetime.now(timezone.utc).isoformat(),
            "error": None,
            "summary": mapping._empty_counts(),
        }
    )
    original = _use_job_store(mapping, json_store, job)
    monkeypatch.setattr(mapping, "_multi_instance", lambda: True)
    try:
        fresh = mapping.email_match_job_status()
        job.doc["updated_at"] = "2020-01-01T00:00:00+00:00"
        stale = mapping.email_match_job_status()
    finally:
        json_store.maintainer_email_match_job_store = original
        mapping._job_task = None

    assert fresh["running"] is True
    assert fresh["current_login"] == "Bee"
    assert stale["running"] is False
    assert "stopped before it finished" in stale["error"]
