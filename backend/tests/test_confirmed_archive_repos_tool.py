"""Admins ask who confirmed archival; repositories already archived on GitHub drop off the list."""

import asyncio
import sys
from types import SimpleNamespace

from fastapi import HTTPException

import services.slack_agent as agent
import services.stale_repo_service as stale


def _decision(name, by="ada", slack="UADA", at="2026-10-01T00:00:00", **extra):
    return {
        "full_name": name,
        "decision": "archive",
        "decided_by_github_login": by,
        "decided_by_slack_user_id": slack,
        "decided_at": at,
        **extra,
    }


class _GitHub:
    def __init__(self, repos):
        self.repos = repos
        self.fetched = []
        self.token_orgs = []

    async def get_org_scan_token(self, owner):
        self.token_orgs.append(owner)
        return f"token-{owner}"

    async def get_repository(self, owner, repo, token):
        name = f"{owner}/{repo}"
        self.fetched.append(name)
        live = self.repos.get(name)
        if live is None:
            raise HTTPException(status_code=404, detail="not found")
        if isinstance(live, Exception):
            raise live
        return live


def _service(monkeypatch, github):
    monkeypatch.setitem(
        sys.modules,
        "main",
        SimpleNamespace(app=SimpleNamespace(state=SimpleNamespace(github_service=github))),
    )
    return agent.SlackAgentService(SimpleNamespace(llm_api_key="", ai_configured=False))


def _as_admin(monkeypatch):
    monkeypatch.setattr(agent, "_require_admin", lambda _slack_user_id: (None, "ada", {}))


def _run(service, emit_task=None, **kwargs):
    return asyncio.run(
        service._tool_list_confirmed_archive_repos(kwargs, {"user": "UADMIN"}, emit_task=emit_task)
    )


def _decisions(monkeypatch, decisions):
    monkeypatch.setattr(stale, "load_archive_decisions", lambda: dict(decisions))


def test_only_repositories_not_archived_yet_are_listed_with_who_confirmed(monkeypatch):
    _as_admin(monkeypatch)
    _decisions(monkeypatch, {
        "acme/old": _decision("acme/old"),
        "acme/done": _decision("acme/done", by="bee", slack="UBEE"),
        "acme/kept": {**_decision("acme/kept"), "decision": "keep"},
        "beta/nomap": _decision("beta/nomap", by="carl", slack=""),
    })
    github = _GitHub({
        "acme/old": {"archived": False},
        "acme/done": {"archived": True},
        "beta/nomap": {"archived": False},
    })
    marked = []
    monkeypatch.setattr(stale, "mark_archived_on_github", lambda names: marked.append(names))
    tasks = []

    async def emit_task(*args):
        tasks.append(args)

    result = _run(_service(monkeypatch, github), emit_task)

    assert sorted(github.fetched) == ["acme/done", "acme/old", "beta/nomap"]
    assert sorted(github.token_orgs) == ["acme", "beta"]
    assert [r["repository"] for r in result["repositories"]] == ["acme/old", "beta/nomap"]
    assert result["repository_count"] == 2
    first, second = result["repositories"]
    assert first["repository_display"] == "[acme/old](https://github.com/acme/old)"
    assert first["confirmed_by_display"] == "<@UADA>"
    assert second["confirmed_by_display"] == "carl"
    assert [r["repository"] for r in result["now_archived"]] == ["acme/done"]
    assert result["now_archived"][0]["confirmed_by_display"] == "<@UBEE>"
    assert marked == [["acme/done"]]
    assert tasks[-1][2] == "complete"


def test_repositories_github_cannot_confirm_are_not_listed_or_marked(monkeypatch):
    _as_admin(monkeypatch)
    _decisions(monkeypatch, {
        "acme/gone": _decision("acme/gone"),
        "acme/flaky": _decision("acme/flaky"),
    })
    github = _GitHub({"acme/flaky": RuntimeError("timeout")})
    monkeypatch.setattr(
        stale, "mark_archived_on_github", lambda names: (_ for _ in ()).throw(AssertionError("no mark"))
    )

    result = _run(_service(monkeypatch, github))

    assert result["repositories"] == []
    assert result["now_archived"] == []
    unchecked = {u["repository"]: u["error"] for u in result["unchecked"]}
    assert set(unchecked) == {"acme/gone", "acme/flaky"}
    assert "timeout" in unchecked["acme/flaky"]


def test_confirmations_already_seen_archived_are_not_checked_again(monkeypatch):
    _as_admin(monkeypatch)
    _decisions(monkeypatch, {
        "acme/done": _decision("acme/done", archived_on_github_at="2026-10-20T00:00:00"),
    })
    github = _GitHub({})

    result = _run(_service(monkeypatch, github))

    assert github.fetched == []
    assert result["repository_count"] == 0
    assert "No repository is waiting" in result["message"]


def test_one_repository_is_checked_alone_and_names_who_confirmed(monkeypatch):
    _as_admin(monkeypatch)
    _decisions(monkeypatch, {
        "acme/seo-tools": _decision("acme/seo-tools", by="bee", slack="UBEE"),
        "acme/other": _decision("acme/other"),
    })
    github = _GitHub({"acme/seo-tools": {"archived": True}, "acme/other": {"archived": False}})
    marked = []
    monkeypatch.setattr(stale, "mark_archived_on_github", lambda names: marked.append(names))

    result = _run(_service(monkeypatch, github), repo_full_name="acme/seo-tools")

    assert github.fetched == ["acme/seo-tools"]
    assert result["confirmed_by_display"] == "<@UBEE>"
    assert result["confirmed_at"] == "2026-10-01T00:00:00"
    assert result["decision"] == "archive"
    assert result["archived_on_github"] is True
    assert marked == [["acme/seo-tools"]]


def test_one_repository_already_marked_archived_still_names_who_confirmed(monkeypatch):
    _as_admin(monkeypatch)
    _decisions(monkeypatch, {
        "acme/seo-tools": _decision(
            "acme/seo-tools", archived_on_github_at="2026-11-02T00:00:00"
        ),
    })
    github = _GitHub({})

    result = _run(_service(monkeypatch, github), repo_full_name="Acme/SEO-Tools")

    assert github.fetched == []
    assert result["repository"] == "acme/seo-tools"
    assert result["confirmed_by_display"] == "<@UADA>"
    assert result["archived_on_github"] is True


def test_one_repository_answered_keep_or_unanswered_is_not_checked(monkeypatch):
    _as_admin(monkeypatch)
    _decisions(monkeypatch, {"acme/kept": {**_decision("acme/kept"), "decision": "keep"}})
    github = _GitHub({})
    service = _service(monkeypatch, github)

    kept = _run(service, repo_full_name="acme/kept")
    unanswered = _run(service, repo_full_name="acme/nobody")
    bad = _run(service, repo_full_name="not a repo")

    assert github.fetched == []
    assert kept["decision"] == "keep"
    assert kept["confirmed_by_display"] == "<@UADA>"
    assert unanswered["decision"] == "pending"
    assert "owner/repo" in bad["error"]


def test_non_admins_are_refused_before_github_is_called(monkeypatch):
    monkeypatch.setattr(
        agent,
        "_require_admin",
        lambda _slack_user_id: ({"error": "Admin access required."}, "bee", {}),
    )
    monkeypatch.setattr(
        stale, "load_archive_decisions", lambda: (_ for _ in ()).throw(AssertionError("no read"))
    )

    result = _run(_service(monkeypatch, _GitHub({})))

    assert "admin-only" in result["error"]


def test_marking_stamps_the_decision_and_drops_the_stale_row(monkeypatch):
    decisions = {
        "acme/done": _decision("acme/done"),
        "acme/old": _decision("acme/old"),
    }
    report = {
        "inactive_days": 60,
        "orgs": [{"org": "acme", "repos": [{"full_name": "acme/done"}, {"full_name": "acme/old"}]}],
    }
    writes = {}

    def updater(store_name, current):
        def update(mutator):
            writes[store_name] = mutator(current)
            return writes[store_name]

        return update

    monkeypatch.setattr(stale.stale_repo_archive_store, "update", updater("decisions", decisions))
    monkeypatch.setattr(stale.stale_repos_store, "update", updater("report", report))

    stale.mark_archived_on_github(["acme/done"])

    assert writes["decisions"]["acme/done"]["archived_on_github_at"]
    assert writes["decisions"]["acme/done"]["decided_by_github_login"] == "ada"
    assert "archived_on_github_at" not in writes["decisions"]["acme/old"]
    assert [r["full_name"] for r in writes["report"]["orgs"][0]["repos"]] == ["acme/old"]
    assert writes["report"]["inactive_days"] == 60


def test_tool_is_registered_as_an_admin_async_tool():
    names = [tool["function"]["name"] for tool in agent.TOOL_DEFINITIONS]
    assert "list_confirmed_archive_repos" in names
    assert "list_confirmed_archive_repos" in agent.ASYNC_TOOLS
    assert "list_confirmed_archive_repos" not in agent.TOOL_IMPLEMENTATIONS
    assert "list_confirmed_archive_repos" in agent.SYSTEM_PROMPT
    tool = next(t for t in agent.TOOL_DEFINITIONS if t["function"]["name"] == "list_confirmed_archive_repos")
    assert "repo_full_name" in tool["function"]["parameters"]["properties"]
