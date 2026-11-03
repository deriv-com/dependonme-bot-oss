"""Removing or adding a maintainer by hand survives later org scans and maintainer refreshes."""

import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from services.repo_maintainers import (
    OPT_OUT_FIELD,
    PINNED_FIELD,
    apply_decisions_to_maintainer_rows,
    apply_repo_maintainer_display_logins,
    decisions_after_edit,
    repo_opt_outs,
    resolve_scanned_display_logins,
)


def _repo(display, opt_out=(), pinned=()):
    return {
        "id": "r1",
        "owner": "acme",
        "name": "app",
        "full_name": "acme/app",
        "maintainer_display_logins": list(display),
        OPT_OUT_FIELD: list(opt_out),
        PINNED_FIELD: list(pinned),
        "maintainers": [],
    }


def test_removing_someone_opts_them_out_and_adding_back_undoes_it():
    repo = _repo(["alice", "bob", "carol"])
    after_remove = decisions_after_edit(repo, ["bob", "carol"])
    assert after_remove == {OPT_OUT_FIELD: ["alice"], PINNED_FIELD: []}

    repo.update(after_remove, maintainer_display_logins=["bob", "carol"])
    after_add_back = decisions_after_edit(repo, ["bob", "carol", "Alice"])
    assert after_add_back[OPT_OUT_FIELD] == []
    assert after_add_back[PINNED_FIELD] == ["Alice"]


def test_adding_someone_pins_them_and_removing_them_clears_the_pin():
    repo = _repo(["alice"])
    after_add = decisions_after_edit(repo, ["alice", "erin"])
    assert after_add == {OPT_OUT_FIELD: [], PINNED_FIELD: ["erin"]}

    repo.update(after_add, maintainer_display_logins=["alice", "erin"])
    after_remove = decisions_after_edit(repo, ["alice"])
    assert after_remove == {OPT_OUT_FIELD: ["erin"], PINNED_FIELD: []}


def test_unchanged_list_keeps_existing_decisions():
    repo = _repo(["bob"], opt_out=["alice"], pinned=["bob"])
    assert decisions_after_edit(repo, ["@Bob"]) == {OPT_OUT_FIELD: ["alice"], PINNED_FIELD: ["bob"]}


def test_scan_result_puts_pins_first_and_never_readds_opt_outs():
    repo = _repo([], opt_out=["Alice"], pinned=["erin", "zoe"])
    out = resolve_scanned_display_logins(["alice", "bob", "erin", "carol"], repo, {"zoe"})
    assert out == ["erin", "bob", "carol"]  # zoe is globally excluded; alice opted out


def test_maintainer_rows_drop_opt_outs_and_include_pins():
    repo = _repo([], opt_out=["alice"], pinned=["erin"])
    rows = [
        {"kind": "user", "login": "Alice"},
        {"kind": "user", "login": "bob"},
        {"kind": "team", "login": "core"},
    ]
    out = apply_decisions_to_maintainer_rows(rows, repo)
    assert [r["login"] for r in out] == ["bob", "core", "erin"]


class _GitHub:
    def __init__(self, contributors):
        self.contributors = contributors
        self.get_org_scan_token = AsyncMock(return_value="t")
        self.list_security_maintainers_and_raw_collaborators = AsyncMock(return_value=([], []))

    async def list_repo_top_contributor_logins(self, owner, name, token, limit=30):
        return list(self.contributors)


def _resync(repo, contributors):
    from services import repo_maintainers_sync

    saved = {}
    with (
        patch.object(repo_maintainers_sync.repositories_store, "update",
                     side_effect=lambda rid, upd: saved.update(upd)),
        patch("services.maintainers_registry.merge_repo_maintainers_into_registry"),
    ):
        out = asyncio.run(repo_maintainers_sync.resync_repo_maintainers(
            repo,
            github_service=_GitHub(contributors),
            settings=SimpleNamespace(org_scan_excluded_github_logins=[]),
        ))
    return out, saved


def test_refresh_does_not_add_an_opted_out_contributor_back():
    repo = _repo(["bob", "carol"], opt_out=["alice"])
    out, saved = _resync(repo, ["alice", "bob", "carol", "dave"])
    assert saved["maintainer_display_logins"] == ["bob", "carol", "dave"]  # dave takes alice's slot
    assert "alice" not in out["maintainers_after"]


def test_refresh_keeps_someone_added_by_hand():
    repo = _repo(["erin", "alice"], pinned=["erin"])
    _out, saved = _resync(repo, ["alice", "bob", "carol"])
    assert saved["maintainer_display_logins"] == ["erin", "alice", "bob", "carol"]


def test_refresh_without_decisions_is_unchanged():
    _out, saved = _resync(_repo([]), ["alice", "bob", "carol", "dave"])
    assert saved["maintainer_display_logins"] == ["alice", "bob", "carol"]


def test_saving_a_maintainer_edit_stores_the_decisions():
    from models import json_store

    repo = _repo(["alice", "bob"])
    saved = {}
    with (
        patch.object(json_store.repositories_store, "update",
                     side_effect=lambda rid, upd: saved.update(upd)),
        patch("services.maintainers_registry.merge_repo_maintainers_into_registry"),
    ):
        canonical = apply_repo_maintainer_display_logins(
            "r1", repo, ["bob"], {"alice": "alice", "bob": "bob"}
        )
    assert canonical == ["bob"]
    assert saved[OPT_OUT_FIELD] == ["alice"] and saved[PINNED_FIELD] == []
    assert repo_opt_outs({**repo, **saved}) == {"alice"}


def _scan(existing, contributors, probe="open"):
    """Run the org scan's per-repo step up to the maintainer write, with GitHub faked."""
    from services import org_scan_service as oss

    svc = oss.OrgScanService.__new__(oss.OrgScanService)
    svc.settings = SimpleNamespace(org_scan_excluded_github_logins=["test-bot-user"])
    gh_service = _GitHub(contributors)
    gh_service.probe_open_security_alerts_status = AsyncMock(return_value=probe)
    svc.github_service = gh_service
    svc._is_cancel_requested = lambda: False
    saved = {}
    with (
        patch.object(oss.repositories_store, "find_one", return_value=existing),
        patch.object(oss.repositories_store, "update", side_effect=lambda rid, upd: saved.update(upd)),
        patch.object(oss.repositories_store, "get_by_id", return_value=None),  # stop before scanning
        patch("services.maintainers_registry.merge_repo_maintainers_into_registry"),
    ):
        gh = {"id": 7, "name": "app", "full_name": "acme/app", "owner": {"login": "acme"}}
        asyncio.run(svc._upsert_and_scan_repo(gh, "t", set(), []))
    return saved


def test_org_scan_does_not_add_an_opted_out_contributor_back():
    saved = _scan(_repo(["bob", "carol"], opt_out=["alice"]), ["alice", "bob", "carol", "dave"])
    assert saved["maintainer_display_logins"] == ["bob", "carol", "dave"]
    assert "alice" not in [m.get("login") for m in saved["maintainers"]]


def test_org_scan_keeps_someone_added_by_hand():
    saved = _scan(_repo(["erin"], pinned=["erin"]), ["alice", "bob", "carol"])
    assert saved["maintainer_display_logins"] == ["erin", "alice", "bob", "carol"]
    assert "erin" in [m.get("login") for m in saved["maintainers"]]


def test_org_scan_without_decisions_is_unchanged():
    saved = _scan(_repo([]), ["test-bot-user", "alice", "bob", "carol", "dave"])
    assert saved["maintainer_display_logins"] == ["alice", "bob", "carol"]
