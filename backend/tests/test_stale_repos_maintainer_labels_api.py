"""GET /api/admin/stale-repos returns maintainer_labels and does not save them.

Label rules live in test_stale_repo_service.py.
"""

import asyncio
import threading

from fastapi import FastAPI
from fastapi.testclient import TestClient

from deps import get_admin_user
from routers.stale_repos import admin_get_stale_repos, admin_router


def test_get_stale_repos_returns_maintainer_labels_without_saving(monkeypatch):
    stored = {
        "inactive_days": 30,
        "orgs": [{"org": "acme", "repos": [{"full_name": "acme/kept"}]}],
    }
    monkeypatch.setattr("routers.stale_repos.load_report", lambda: stored)
    monkeypatch.setattr("services.stale_repo_service.load_archive_decisions", lambda: {})
    monkeypatch.setattr("services.stale_repo_service.load_dm_history", lambda: {})
    monkeypatch.setattr("services.stale_repo_service._stored_repos_by_name", lambda: {})
    monkeypatch.setattr(
        "services.stale_repo_service.maintainer_slack_mappings_store.get_all",
        lambda: [],
    )

    def refuse_persist(*_args, **_kwargs):
        raise AssertionError("GET must not write the stale report")

    monkeypatch.setattr("services.stale_repo_service.stale_repos_store.set", refuse_persist)

    app = FastAPI()
    app.include_router(admin_router, prefix="/api/admin/stale-repos")
    app.dependency_overrides[get_admin_user] = lambda: {"id": "admin"}
    response = TestClient(app).get("/api/admin/stale-repos")

    assert response.status_code == 200, response.text
    row = response.json()["orgs"][0]["repos"][0]
    assert row["maintainer_labels"] == []
    assert "maintainer_labels" not in stored["orgs"][0]["repos"][0]


def test_get_stale_repos_reads_off_the_event_loop(monkeypatch):
    seen = {}

    def view(_doc):
        seen["thread"] = threading.get_ident()
        return {"inactive_days": None, "generated_at": None, "total": 0, "orgs": []}

    monkeypatch.setattr("routers.stale_repos.report_view", view)
    monkeypatch.setattr("routers.stale_repos.load_report", lambda: {})

    async def run():
        seen["loop_thread"] = threading.get_ident()
        return await admin_get_stale_repos(_admin={"id": "admin"})

    result = asyncio.run(run())
    assert result["orgs"] == []
    assert seen["thread"] != seen["loop_thread"]
