"""Write-path authorization and the shared fix path guard.

Covers: path guard (``.github/``, ``..``, absolute, unknown paths), the live push requirement
for App-token actions on org-scanned repos (subscriptions and security-manager roles are not
enough), direct commit / auto-merge running with the user's own token, and admin-only
analytics collection.
"""

import asyncio
import sys
from types import SimpleNamespace

import httpx
import pytest
from fastapi import FastAPI, HTTPException
from fastapi.testclient import TestClient

import deps
import routers.issues as issues_router
import routers.repos as repos_router
from services import repo_access
from services.github_service import (
    GitHubService,
    UnsafeRepoWritePath,
    normalize_repo_write_path,
)
from services.repo_access import (
    allowed_fix_paths_for_issues,
    guard_fix_path,
    user_has_live_repo_write,
)

USER_TOKEN = "user-oauth-token"
APP_TOKEN = "app-installation-token"


class FakeStore:
    def __init__(self, rows=None):
        self.rows = {r["id"]: dict(r) for r in (rows or [])}

    def _match(self, row, filters):
        return all(row.get(k) == v for k, v in filters.items())

    def get_by_id(self, id):
        return self.rows.get(id)

    def get_all(self):
        return list(self.rows.values())

    def find_one(self, **filters):
        return next((r for r in self.rows.values() if self._match(r, filters)), None)

    def find_many(self, **filters):
        return [r for r in self.rows.values() if self._match(r, filters)]

    def update(self, id, updates):
        if id in self.rows:
            self.rows[id].update(updates)
        return self.rows.get(id)

    def insert(self, row):
        self.rows[row["id"]] = dict(row)
        return row

    def delete(self, id):
        return self.rows.pop(id, None) is not None

    def invalidate_cache(self):
        pass


class FakeGitHub:
    """Answers ``GET /repos`` per token; records writes."""

    def __init__(self, perms_by_token=None, collaborator_write=None):
        self.perms_by_token = perms_by_token or {}
        self.collaborator_write = collaborator_write
        self.calls = []

    async def get_repository(self, owner, repo, token):
        if token not in self.perms_by_token:
            raise HTTPException(status_code=404, detail="Repository not found")
        return {"permissions": self.perms_by_token[token], "default_branch": "main"}

    async def get_org_scan_token(self, org=None):
        return APP_TOKEN

    async def user_has_repo_write_permission(self, owner, repo, username, token):
        self.calls.append(("collaborator_permission", username, token))
        return self.collaborator_write

    async def commit_file(self, **kw):
        self.calls.append(("commit_file", kw))
        return {"commit_sha": "abc", "commit_url": "https://github.com/acme/app/commit/abc"}

    async def create_pull_request(self, **kw):
        self.calls.append(("create_pull_request", kw))
        return {"pr_number": 7, "pr_url": "https://github.com/acme/app/pull/7", "merged": True}

    async def get_dispatch_token(self):
        return None

    def _detect_package_manager(self, path):
        return None

    def _detect_go_lockfile(self, path):
        return False


PUSH = {"admin": False, "maintain": False, "push": True, "triage": True, "pull": True}
SECURITY_ONLY = {"admin": False, "maintain": False, "push": False, "triage": True, "pull": True}

ORG_REPO = {
    "id": "repo1",
    "owner": "acme",
    "name": "app",
    "full_name": "acme/app",
    "default_branch": "main",
    "org_scan_included": True,
    "maintainers": [],
}

LOCK_ISSUE = {
    "id": "issue1",
    "repository_id": "repo1",
    "type": "dependabot",
    "title": "lodash prototype pollution",
    "severity": "high",
    "status": "open",
    "file_path": "web/package-lock.json",
    "package_name": "lodash",
}


@pytest.fixture(autouse=True)
def _clear_live_write_cache():
    repo_access._live_write_cache.clear()
    yield
    repo_access._live_write_cache.clear()


def _user(**extra):
    return {"id": "u1", "github_username": "alice", "_github_token": USER_TOKEN, **extra}


# --------------------------------------------------------------------------------------------
# Path guard
# --------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "path",
    [
        ".github/workflows/x.yml",
        ".GitHub/workflows/x.yml",
        "./.github/dependabot.yml",
        "web/../.github/workflows/x.yml",
        "../outside.txt",
        "/etc/passwd",
        ".git/config",
        "web/.git/hooks/pre-commit",
        "web\\package.json",
        "",
        "   ",
    ],
)
def test_path_guard_rejects_unsafe_paths(path):
    with pytest.raises(UnsafeRepoWritePath):
        normalize_repo_write_path(path)
    with pytest.raises(UnsafeRepoWritePath):
        guard_fix_path(path, {path, "package.json"})


def test_path_guard_rejects_paths_not_identified_for_the_alerts():
    allowed = allowed_fix_paths_for_issues([LOCK_ISSUE])
    with pytest.raises(UnsafeRepoWritePath):
        guard_fix_path("web/src/index.js", allowed)
    with pytest.raises(UnsafeRepoWritePath):
        guard_fix_path("package.json", allowed)  # different directory


def test_path_guard_accepts_manifest_for_lock_file_alert():
    allowed = allowed_fix_paths_for_issues([LOCK_ISSUE])
    assert "web/package.json" in allowed
    assert guard_fix_path("web/package.json", allowed) == "web/package.json"
    assert guard_fix_path("./web//package.json", allowed) == "web/package.json"


def test_alert_in_workflow_file_is_never_an_allowed_target():
    allowed = allowed_fix_paths_for_issues([{"file_path": ".github/workflows/ci.yml"}])
    assert allowed == set()


def test_service_write_functions_refuse_github_dir_before_any_request(monkeypatch):
    def no_http(*_a, **_k):
        raise AssertionError("no GitHub request may be made for an unsafe path")

    monkeypatch.setattr("services.github_service.httpx.AsyncClient", no_http)
    svc = GitHubService(SimpleNamespace())
    with pytest.raises(UnsafeRepoWritePath):
        asyncio.run(
            svc.create_branch_with_files(
                owner="acme", repo="app", base_branch="main", head_branch="b",
                files={".github/workflows/pwn.yml": "on: push"},
                commit_message="m", token=APP_TOKEN,
            )
        )
    with pytest.raises(UnsafeRepoWritePath):
        asyncio.run(
            svc.commit_file(
                owner="acme", repo="app", path="../x", content="c", message="m", token=USER_TOKEN,
            )
        )


# --------------------------------------------------------------------------------------------
# Live push check
# --------------------------------------------------------------------------------------------


def test_live_write_uses_user_token_and_is_cached():
    gh = FakeGitHub({USER_TOKEN: PUSH})
    assert asyncio.run(user_has_live_repo_write(_user(), "acme", "app", gh)) is True
    gh.perms_by_token[USER_TOKEN] = SECURITY_ONLY
    # Cached for 60s.
    assert asyncio.run(user_has_live_repo_write(_user(), "acme", "app", gh)) is True
    repo_access._live_write_cache.clear()
    assert asyncio.run(user_has_live_repo_write(_user(), "acme", "app", gh)) is False


def test_live_write_falls_back_to_app_collaborator_check_when_user_token_cannot_see_repo():
    gh = FakeGitHub({}, collaborator_write=True)
    assert asyncio.run(user_has_live_repo_write(_user(), "acme", "app", gh)) is True
    assert ("collaborator_permission", "alice", APP_TOKEN) in gh.calls

    repo_access._live_write_cache.clear()
    gh_security = FakeGitHub({}, collaborator_write=False)
    assert asyncio.run(user_has_live_repo_write(_user(), "acme", "app", gh_security)) is False


def _repos_client(monkeypatch, gh, *, subscriptions=(), bulk_state=None, user=None):
    monkeypatch.setattr(repos_router, "repositories_store", FakeStore([ORG_REPO]))
    monkeypatch.setattr(repos_router, "subscriptions_store", FakeStore(list(subscriptions)))
    monkeypatch.setattr(repos_router, "security_issues_store", FakeStore([LOCK_ISSUE]))
    states = FakeStore([bulk_state] if bulk_state else [])
    monkeypatch.setattr(repos_router, "bulk_fix_suggestions_store", states)
    app = FastAPI()
    app.include_router(repos_router.router, prefix="/api/repos")
    app.dependency_overrides[deps.get_current_user] = lambda: user or _user()
    app.dependency_overrides[deps.get_github_service] = lambda: gh
    app.dependency_overrides[deps.get_scanner_service] = lambda: SimpleNamespace()
    return TestClient(app), states


READY_STATE = {
    "id": "bf1",
    "repository_id": "repo1",
    "status": "ready",
    "fixes": {"web/package.json": '{"dependencies": {"lodash": "4.17.21"}}'},
    "summary": "server summary",
    "allowed_files": ["web/package.json"],
}

PR_BODY_STATS = {"total": 1, "critical": 0, "high": 1, "medium": 0, "low": 0}


def test_subscription_without_live_push_cannot_create_bulk_pr(monkeypatch):
    gh = FakeGitHub({USER_TOKEN: SECURITY_ONLY})
    sub = {"id": "s1", "user_id": "u1", "repository_id": "repo1"}
    client, states = _repos_client(monkeypatch, gh, subscriptions=[sub], bulk_state=READY_STATE)

    for path, body in (
        ("bulk-fix-create-pr", {"fixes": READY_STATE["fixes"], "summary": "s", "stats": PR_BODY_STATS}),
        ("bulk-fix-generate", None),
        ("bulk-fix-close-pr", {"pr_number": 1}),
        ("bulk-fix-clear", None),
    ):
        r = client.post(f"/api/repos/repo1/{path}", json=body)
        assert r.status_code in (403, 404), (path, r.status_code, r.text)
    assert client.get("/api/repos/repo1/bulk-fix-prompt").status_code in (403, 404)
    assert states.get_by_id("bf1")["status"] == "ready"


def test_bulk_pr_uses_server_stored_content_and_rejects_unknown_paths(monkeypatch):
    gh = FakeGitHub({USER_TOKEN: PUSH})
    client, states = _repos_client(monkeypatch, gh, bulk_state=dict(READY_STATE))
    captured = {}

    async def fake_bg(**kw):
        captured.update(kw)

    monkeypatch.setattr(repos_router, "_create_bulk_fix_pr_background", fake_bg)
    monkeypatch.setitem(sys.modules, "main", SimpleNamespace(app=SimpleNamespace()))

    bad = client.post(
        "/api/repos/repo1/bulk-fix-create-pr",
        json={"fixes": {".github/workflows/x.yml": "on: push"}, "summary": "s", "stats": PR_BODY_STATS},
    )
    assert bad.status_code == 400, bad.text
    assert not captured

    ok = client.post(
        "/api/repos/repo1/bulk-fix-create-pr",
        json={"fixes": {"web/package.json": "TAMPERED"}, "summary": "client", "stats": PR_BODY_STATS},
    )
    assert ok.status_code == 200, ok.text
    assert captured["fixes"] == READY_STATE["fixes"]
    assert captured["summary"] == "server summary"
    assert captured["github_token"] == APP_TOKEN


def test_close_bulk_pr_only_closes_the_recorded_pr(monkeypatch):
    gh = FakeGitHub({USER_TOKEN: PUSH})
    state = {**READY_STATE, "status": "pr_created", "pr_number": 42}
    client, _ = _repos_client(monkeypatch, gh, bulk_state=state)
    r = client.post("/api/repos/repo1/bulk-fix-close-pr", json={"pr_number": 1})
    assert r.status_code == 400


def test_bulk_pr_background_drops_disallowed_paths_from_any_caller(monkeypatch):
    """Slack agent / critical autofix pass stored or LLM-chosen fixes straight to the background task."""
    monkeypatch.setattr(repos_router, "security_issues_store", FakeStore([LOCK_ISSUE]))
    states = FakeStore([{**READY_STATE, "allowed_files": None, "status": "pr_creating"}])
    monkeypatch.setattr(repos_router, "bulk_fix_suggestions_store", states)
    written = []

    class GH:
        async def get_dispatch_token(self):
            return None

        def _detect_package_manager_from_repo_files(self, paths):
            return "npm"

        async def create_branch_with_files(self, **kw):
            written.append(kw["files"])
            raise RuntimeError("stop after branch")

    app = SimpleNamespace(state=SimpleNamespace(github_service=GH(), notification_service=None))
    stats = SimpleNamespace(total=1, critical=0, high=1, medium=0, low=0)
    asyncio.run(
        repos_router._create_bulk_fix_pr_background(
            "repo1", "u1", ORG_REPO,
            {".github/workflows/pwn.yml": "x", "web/package.json": "ok", "web/evil.js": "x"},
            "s", stats, APP_TOKEN, app,
        )
    )
    assert written == [{"web/package.json": "ok"}]

    written.clear()
    asyncio.run(
        repos_router._create_bulk_fix_pr_background(
            "repo1", "u1", ORG_REPO, {".github/workflows/pwn.yml": "x"}, "s", stats, APP_TOKEN, app,
        )
    )
    assert written == []
    assert states.get_by_id("bf1")["status"] == "error"


def test_subscribe_by_url_rejects_traversal_and_query_chars(monkeypatch):
    gh = FakeGitHub({USER_TOKEN: PUSH})
    client, _ = _repos_client(monkeypatch, gh)
    for url in ("../app", "acme/..", "https://github.com/acme/app?x=1", "acme/app#frag", "./app"):
        r = client.post("/api/repos/subscribe-by-url", json={"url": url})
        assert r.status_code == 400, (url, r.status_code, r.text)


# --------------------------------------------------------------------------------------------
# Single-issue commit / PR
# --------------------------------------------------------------------------------------------


FIX = {
    "id": "fix1",
    "issue_id": "issue1",
    "target_file_path": "web/package.json",
    "is_lock_file_fix": True,
    "fixed_content": '{"dependencies": {"lodash": "4.17.21"}}',
    "explanation": "bump",
}


def _issues_client(monkeypatch, gh, *, user=None, fix=None, repo=None):
    snapshot_repo = repo or {
        **ORG_REPO,
        "maintainers": [
            {"kind": "user", "login": "alice", "role_name": "security manager",
             "permissions": {"admin": False, "maintain": False, "push": False}},
        ],
    }
    monkeypatch.setattr(issues_router, "repositories_store", FakeStore([snapshot_repo]))
    monkeypatch.setattr(issues_router, "subscriptions_store", FakeStore([]))
    issues = FakeStore([LOCK_ISSUE])
    monkeypatch.setattr(issues_router, "security_issues_store", issues)
    monkeypatch.setattr(issues_router, "fix_suggestions_store", FakeStore([fix or FIX]))
    monkeypatch.setattr(issues_router, "users_store", FakeStore([]))
    app = FastAPI()
    app.include_router(issues_router.router, prefix="/api/issues")
    app.dependency_overrides[deps.get_current_user] = lambda: user or _user()
    app.dependency_overrides[deps.get_github_service] = lambda: gh
    app.dependency_overrides[deps.get_ai_service] = lambda: SimpleNamespace(
        generate_commit_message=lambda **_: "fix(security): bump lodash"
    )
    fake_main_app = SimpleNamespace(
        state=SimpleNamespace(github_service=gh, notification_service=SimpleNamespace())
    )
    monkeypatch.setitem(sys.modules, "main", SimpleNamespace(app=fake_main_app))
    return TestClient(app), issues


def test_security_role_user_cannot_commit_or_open_pr(monkeypatch):
    gh = FakeGitHub({USER_TOKEN: SECURITY_ONLY})
    client, _ = _issues_client(monkeypatch, gh)
    assert client.post("/api/issues/issue1/commit").status_code == 403
    assert client.post("/api/issues/issue1/create-pr", json={"auto_merge": False}).status_code == 403
    assert client.post("/api/issues/issue1/close-pr").status_code == 403
    assert not [c for c in gh.calls if c[0] in ("commit_file", "create_pull_request")]


def test_direct_commit_runs_with_user_token_on_manifest_path(monkeypatch):
    gh = FakeGitHub({USER_TOKEN: PUSH})
    client, issues = _issues_client(monkeypatch, gh)
    r = client.post("/api/issues/issue1/commit")
    assert r.status_code == 200, r.text
    assert r.json()["success"] is True
    (_, kw), = [c for c in gh.calls if c[0] == "commit_file"]
    assert kw["token"] == USER_TOKEN
    assert kw["path"] == "web/package.json"
    assert kw["branch"] == "main"


def test_direct_commit_refused_by_branch_protection_is_403(monkeypatch):
    gh = FakeGitHub({USER_TOKEN: PUSH})

    async def protected(**kw):
        raise HTTPException(status_code=409, detail="Failed to commit file: {raw github body}")

    gh.commit_file = protected
    client, _ = _issues_client(monkeypatch, gh)
    r = client.post("/api/issues/issue1/commit")
    assert r.status_code == 403
    assert "raw github body" not in r.text


def test_commit_and_auto_merge_require_user_token(monkeypatch):
    # Super-admin passes the live check without a user token, but still cannot commit as the App.
    monkeypatch.setattr(repo_access, "is_super_admin_user", lambda u: True)
    gh = FakeGitHub({})
    client, _ = _issues_client(monkeypatch, gh, user=_user(_github_token=None))
    assert client.post("/api/issues/issue1/commit").status_code == 403
    assert client.post("/api/issues/issue1/create-pr", json={"auto_merge": True}).status_code == 403
    assert not [c for c in gh.calls if c[0] in ("commit_file", "create_pull_request")]


def test_commit_rejects_fix_targeting_github_dir(monkeypatch):
    gh = FakeGitHub({USER_TOKEN: PUSH})
    client, _ = _issues_client(
        monkeypatch, gh, fix={**FIX, "target_file_path": ".github/workflows/ci.yml"}
    )
    assert client.post("/api/issues/issue1/commit").status_code == 400
    assert not [c for c in gh.calls if c[0] == "commit_file"]


def test_auto_merge_pr_opens_with_app_token_and_merges_with_user_token(monkeypatch):
    gh = FakeGitHub({USER_TOKEN: PUSH})
    client, issues = _issues_client(monkeypatch, gh)
    r = client.post("/api/issues/issue1/create-pr", json={"auto_merge": True})
    assert r.status_code == 200, r.text
    (_, kw), = [c for c in gh.calls if c[0] == "create_pull_request"]
    assert kw["token"] == APP_TOKEN
    assert kw["merge_token"] == USER_TOKEN
    assert kw["auto_merge"] is True
    assert kw["file_path"] == "web/package.json"


def test_github_service_merges_only_with_merge_token(monkeypatch):
    seen = []

    def handler(request: httpx.Request):
        seen.append((request.method, request.url.path, request.headers.get("Authorization")))
        path = request.url.path
        if request.method == "GET" and path.endswith("/git/refs/heads/main"):
            return httpx.Response(200, json={"object": {"sha": "base"}})
        if request.method == "POST" and path.endswith("/git/refs"):
            return httpx.Response(201, json={})
        if request.method == "GET" and "/contents/" in path:
            return httpx.Response(404, json={})
        if request.method == "PUT" and "/contents/" in path:
            return httpx.Response(201, json={"commit": {"sha": "c1"}})
        if request.method == "POST" and path.endswith("/pulls"):
            return httpx.Response(201, json={"number": 5, "html_url": "u", "head": {"sha": "c1"}})
        if request.method == "PUT" and path.endswith("/merge"):
            return httpx.Response(200, json={"merged": True})
        if request.method == "DELETE":
            return httpx.Response(204)
        return httpx.Response(500)

    real_client = httpx.AsyncClient
    monkeypatch.setattr(
        "services.github_service.httpx.AsyncClient",
        lambda *a, **k: real_client(transport=httpx.MockTransport(handler), **k),
    )
    svc = GitHubService(SimpleNamespace())
    common = dict(
        owner="acme", repo="app", base_branch="main", head_branch="dependonme/fix",
        file_path="web/package.json", content="{}", commit_message="m",
        pr_title="t", pr_body="b", token=APP_TOKEN, auto_merge=True,
    )

    result = asyncio.run(svc.create_pull_request(**common, merge_token=USER_TOKEN))
    assert result["merged"] is True
    merges = [s for s in seen if s[1].endswith("/merge")]
    assert merges == [("PUT", "/repos/acme/app/pulls/5/merge", f"Bearer {USER_TOKEN}")]
    pr_posts = [s for s in seen if s[0] == "POST" and s[1].endswith("/pulls")]
    assert pr_posts[0][2] == f"Bearer {APP_TOKEN}"

    seen.clear()
    result = asyncio.run(svc.create_pull_request(**common))
    assert result["merged"] is False
    assert not [s for s in seen if s[1].endswith("/merge")]


# --------------------------------------------------------------------------------------------
# Analytics
# --------------------------------------------------------------------------------------------


def test_analytics_viewer_cannot_trigger_collection(monkeypatch):
    import routers.analytics as analytics_router

    started = []

    class Svc:
        def get_status(self):
            return {"collection_status": "never"}

        async def collect_daily_analytics(self, force=False):
            started.append(force)

    role = {"value": deps.ROLE_ANALYTICS_VIEWER}
    monkeypatch.setattr(deps, "get_user_role", lambda user: role["value"])
    app = FastAPI()
    app.include_router(analytics_router.router, prefix="/api/analytics")
    app.dependency_overrides[deps.get_current_user] = lambda: _user()
    app.dependency_overrides[analytics_router.get_analytics_service] = lambda: Svc()
    client = TestClient(app)

    assert client.get("/api/analytics/status").status_code == 200
    assert client.post("/api/analytics/collect?force=true").status_code == 403
    assert started == []

    role["value"] = deps.ROLE_ADMIN
    assert client.post("/api/analytics/collect?force=true").status_code == 200
    assert started == [True]


def test_fix_contents_need_repo_access_not_just_org_membership(monkeypatch):
    """GET /fix returns the repository file; scanned-org membership alone must not read it."""
    gh = FakeGitHub({USER_TOKEN: {"admin": False, "maintain": False, "push": False, "pull": False}})
    client, _ = _issues_client(
        monkeypatch, gh, fix={**FIX, "original_content": "PRIVATE"}, repo={**ORG_REPO, "maintainers": []}
    )

    async def member(*_a, **_k):
        return True

    monkeypatch.setattr(issues_router, "user_is_scanned_org_member", member)
    resp = client.get("/api/issues/issue1/fix")
    assert resp.status_code == 403 and "PRIVATE" not in resp.text


def test_dismiss_needs_live_write_not_the_maintainer_snapshot(monkeypatch):
    """A stale or security-only snapshot entry must not dismiss alerts with the App token."""
    gh = FakeGitHub({USER_TOKEN: SECURITY_ONLY})
    client, issues = _issues_client(monkeypatch, gh)
    resp = client.post("/api/issues/issue1/dismiss", json={"reason": "tolerable_risk"})
    assert resp.status_code == 403
    assert issues.get_by_id("issue1")["status"] == "open"
