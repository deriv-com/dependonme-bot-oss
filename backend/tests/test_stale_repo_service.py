"""Stale classification does not depend on a stored day count in code."""

import asyncio
from datetime import datetime, timedelta, timezone
from inspect import signature
from types import SimpleNamespace
from unittest.mock import patch

from deps import get_admin_user
from services.stale_repo_service import (
    DM_LOG_PER_REPO_CAP,
    StaleRepoService,
    accumulate_repo_alert_counts,
    append_dm_log,
    classify_listings,
    classify_org_repos,
    classify_repository,
    coerce_inactive_days,
    days_since_push,
    load_stale_scan_dm_plan,
    merge_kind_counts,
    plan_stale_scan_dms,
    previous_alert_counts,
    STALE_ARCHIVE_SELECT_ACTION_ID,
    archive_choice_from_option,
    archive_status,
    repo_from_archive_block_id,
    report_view,
    slack_archive_messages_for_org,
    slack_blocks_for_org,
    stale_repos_by_slack_user,
    valid_repo_full_name,
    validate_inactive_days,
)


NOW = datetime(2026, 10, 9, tzinfo=timezone.utc)


def _repo(name: str, days_ago: int, **extra):
    pushed = (NOW - timedelta(days=days_ago)).strftime("%Y-%m-%dT%H:%M:%SZ")
    return {
        "full_name": name,
        "html_url": f"https://github.com/{name}",
        "pushed_at": pushed,
        "private": False,
        "archived": False,
        **extra,
    }


def test_unset_and_invalid_day_counts_are_not_a_timeframe():
    assert coerce_inactive_days(None) is None
    assert coerce_inactive_days("60") == 60
    assert coerce_inactive_days(0) is None
    assert coerce_inactive_days(3651) is None
    try:
        validate_inactive_days(True)
        raised = False
    except ValueError:
        raised = True
    assert raised


def test_repo_is_stale_only_when_last_push_is_older_than_saved_days():
    counts = {
        "acme/old": {"dependabot": 2, "secret_scanning": 0, "code_scanning": 1},
    }
    recent = classify_repository(_repo("acme/new", 10), 30, counts, NOW)
    exact = classify_repository(_repo("acme/exact", 30), 30, counts, NOW)
    stale = classify_repository(_repo("acme/old", 31), 30, counts, NOW)
    archived = classify_repository(_repo("acme/box", 400, archived=True), 30, counts, NOW)

    assert recent is None
    assert exact is None
    assert archived is None
    assert stale is not None
    assert stale["days_inactive"] == 31
    assert stale["open_dependabot"] == 2
    assert stale["open_code_scanning"] == 1
    assert stale["open_security_issues"] == 3
    assert stale["open_secret_scanning"] == 0


def test_classify_org_sorts_most_inactive_first_and_skips_missing_push():
    rows = classify_org_repos(
        [
            _repo("acme/mid", 40),
            {"full_name": "acme/unknown", "private": True},
            _repo("acme/oldest", 100, private=True),
        ],
        30,
        {},
        NOW,
    )
    assert [row["full_name"] for row in rows] == ["acme/oldest", "acme/mid"]
    assert rows[0]["visibility"] == "private"
    assert days_since_push("not-a-date", NOW) is None


def test_github_alert_names_count_dependabot_per_repo():
    counts = {}
    accumulate_repo_alert_counts(
        counts,
        ["Acme/Old", "acme/old", "acme/other", "skip"],
        "dependabot",
    )
    accumulate_repo_alert_counts(counts, ["acme/old"], "secret_scanning")
    assert counts["acme/old"]["dependabot"] == 2
    assert counts["acme/old"]["secret_scanning"] == 1
    assert counts["acme/other"]["dependabot"] == 1
    assert "skip" not in counts


def test_merge_kind_counts_keeps_kinds_github_did_not_return():
    base = {"acme/old": {"dependabot": 4, "secret_scanning": 2, "code_scanning": 1}}
    incoming = {"acme/old": {"dependabot": 9, "secret_scanning": 0, "code_scanning": 0}}
    merge_kind_counts(base, incoming, ["dependabot"])
    assert base["acme/old"]["dependabot"] == 9
    assert base["acme/old"]["secret_scanning"] == 2
    assert base["acme/old"]["code_scanning"] == 1


def test_classify_listings_keeps_previous_rows_when_listing_fails():
    previous = {
        "orgs": [
            {
                "org": "acme",
                "error": None,
                "repos": [{"full_name": "acme/old", "days_inactive": 90}],
            }
        ]
    }
    orgs = classify_listings(
        ["acme"],
        {"acme": RuntimeError("github down")},
        inactive_days=30,
        issue_counts={},
        previous_doc=previous,
        now=NOW,
    )
    assert orgs[0]["error"] == "github down"
    assert orgs[0]["repos"] == [{"full_name": "acme/old", "days_inactive": 90}]


def test_classify_listings_replaces_rows_when_listing_succeeds():
    previous = {
        "orgs": [{"org": "acme", "repos": [{"full_name": "acme/old", "days_inactive": 90}]}]
    }
    orgs = classify_listings(
        ["acme"],
        {"acme": [_repo("acme/mid", 40)]},
        inactive_days=30,
        issue_counts={},
        previous_doc=previous,
        now=NOW,
    )
    assert orgs[0]["error"] is None
    assert [row["full_name"] for row in orgs[0]["repos"]] == ["acme/mid"]


def test_classify_listings_keeps_old_repo_owners_when_the_repo_is_still_stale():
    previous = {
        "orgs": [
            {
                "org": "acme",
                "repos": [
                    {
                        "full_name": "acme/ancient",
                        "days_inactive": 400,
                        "historical_owner_logins": ["OldOwner"],
                    }
                ],
            }
        ]
    }
    orgs = classify_listings(
        ["acme"],
        {"acme": [_repo("acme/ancient", 400)]},
        inactive_days=30,
        issue_counts={},
        previous_doc=previous,
        now=NOW,
    )
    assert orgs[0]["repos"][0]["historical_owner_logins"] == ["OldOwner"]


def _route_map(rtr):
    mapped = set()
    for route in rtr.routes:
        methods = getattr(route, "methods", None) or set()
        for method in methods:
            mapped.add((route.path, method))
    return mapped


def test_previous_alert_counts_keep_live_badges_for_unscanned_repos():
    counts = previous_alert_counts(
        {
            "orgs": [
                {
                    "org": "acme",
                    "repos": [
                        {
                            "full_name": "Acme/Old",
                            "open_dependabot": 7,
                            "open_secret_scanning": 1,
                            "open_code_scanning": 2,
                        }
                    ],
                }
            ]
        }
    )
    assert counts["acme/old"] == {
        "dependabot": 7,
        "secret_scanning": 1,
        "code_scanning": 2,
    }


class _FrozenDateTime(datetime):
    @classmethod
    def now(cls, tz=None):
        return NOW


def _run_scan_apply(listings, documents, github=None):
    """Scheduled-scan path: no explicit day count, no GitHub alert fetch."""
    queued = list(documents)
    patched = {}
    saved = {}

    def load():
        return queued.pop(0) if queued else documents[-1]

    def fake_patch(updates):
        patched.update(updates)
        base = documents[-1]
        return {**base, **updates}

    def fake_save(doc):
        saved.update(doc)

    service = StaleRepoService(SimpleNamespace(org_scan_github_orgs=["acme"]), github, None)
    with (
        patch("services.stale_repo_service._stored_repos_by_name", return_value={}),
        patch("services.stale_repo_service.datetime", _FrozenDateTime),
        patch("services.stale_repo_service.load_report", side_effect=load),
        patch("services.stale_repo_service.patch_report", side_effect=fake_patch),
        patch("services.stale_repo_service.save_report", side_effect=fake_save),
        patch("services.stale_repo_service.open_security_counts_by_full_name") as stored,
    ):
        view = asyncio.run(
            service.apply_listings(
                ["acme"],
                listings,
                post_slack=False,
                fetch_github_alerts=False,
            )
        )
    return view, patched, saved, stored


def test_scheduled_scan_keeps_previous_counts_instead_of_stored_zeros():
    previous = {
        "inactive_days": 60,
        "orgs": [
            {
                "org": "acme",
                "repos": [
                    {
                        "full_name": "acme/old",
                        "open_dependabot": 7,
                        "open_secret_scanning": 1,
                        "open_code_scanning": 2,
                    }
                ],
            }
        ],
    }
    view, patched, saved, stored = _run_scan_apply(
        {"acme": [_repo("acme/old", 90)]},
        [previous, previous],
    )
    row = view["orgs"][0]["repos"][0]
    assert row["open_dependabot"] == 7
    assert row["open_secret_scanning"] == 1
    assert row["open_code_scanning"] == 2
    assert row["open_security_issues"] == 10
    assert "inactive_days" not in patched
    assert saved == {}
    stored.assert_not_called()
    assert view["inactive_days"] == 60


def test_scheduled_scan_reclassifies_when_admin_changes_the_day_count():
    before = {"inactive_days": 60, "orgs": []}
    after = {
        "inactive_days": 30,
        "orgs": [
            {
                "org": "acme",
                "repos": [
                    {
                        "full_name": "acme/mid",
                        "open_dependabot": 4,
                        "open_secret_scanning": 0,
                        "open_code_scanning": 0,
                    }
                ],
            }
        ],
    }
    view, patched, saved, _stored = _run_scan_apply(
        {"acme": [_repo("acme/mid", 40)]},
        [before, after],
    )
    assert [row["full_name"] for row in view["orgs"][0]["repos"]] == ["acme/mid"]
    assert view["orgs"][0]["repos"][0]["open_dependabot"] == 4
    assert view["inactive_days"] == 30
    assert "inactive_days" not in patched
    assert saved == {}


def test_scheduled_scan_does_not_look_up_old_repo_owners():
    class GitHub:
        def __init__(self):
            self.calls = []

        async def get_org_scan_token(self, org):
            self.calls.append(("token", org))
            return "ghs-test"

        async def list_repo_all_time_contributor_logins(self, owner, repo, token, *, limit=10):
            self.calls.append(("contributors", f"{owner}/{repo}"))
            return ["OldOwner"]

    github = GitHub()
    previous = {"inactive_days": 30, "orgs": []}
    view, _patched, _saved, _stored = _run_scan_apply(
        {"acme": [_repo("acme/ancient", 90)]},
        [previous, previous],
        github=github,
    )
    assert [row["full_name"] for row in view["orgs"][0]["repos"]] == ["acme/ancient"]
    assert github.calls == []


def test_report_view_has_no_edit_flag(monkeypatch):
    monkeypatch.setattr("services.stale_repo_service.load_archive_decisions", lambda: {})
    view = report_view({"inactive_days": 30, "orgs": []})
    assert "can_edit" not in view
    assert view["inactive_days"] == 30


def test_report_view_labels_maintainers_with_slack_names(monkeypatch):
    monkeypatch.setattr("services.stale_repo_service.load_archive_decisions", lambda: {})
    monkeypatch.setattr("services.stale_repo_service.load_dm_history", lambda: {})
    monkeypatch.setattr(
        "services.stale_repo_service._stored_repos_by_name",
        lambda: {
            "acme/mapped": {
                "full_name": "acme/mapped",
                "maintainer_display_logins": ["Ada", "Bea", "Cara"],
            },
            "acme/recorded": {
                "full_name": "acme/recorded",
                "maintainer_display_logins": ["Ada"],
            },
            "acme/muted": {
                "full_name": "acme/muted",
                "maintainer_display_logins": ["Dana"],
                "slack_mention_ignore_logins": ["Dana"],
            },
        },
    )
    monkeypatch.setattr(
        "services.stale_repo_service.maintainer_slack_mappings_store.get_all",
        lambda: [
            {
                "github_login_normalized": "ada",
                "slack_display_name": "Ada Lovelace",
                "slack_username": "ada",
            },
            {
                "github_login_normalized": "bea",
                "slack_display_name": "  ",
                "slack_username": "bea.slack",
            },
            {
                "github_login_normalized": "dana",
                "slack_display_name": "Dana Slack",
                "inactive": True,
            },
            {
                "github_login_normalized": "oldowner",
                "slack_username": "old.owner",
            },
        ],
    )
    stored = {
        "inactive_days": 30,
        "orgs": [
            {
                "org": "acme",
                "repos": [
                    {"full_name": "acme/mapped"},
                    {
                        "full_name": "acme/recorded",
                        "historical_owner_logins": ["OldOwner"],
                    },
                    {"full_name": "acme/owners", "historical_owner_logins": ["OldOwner", "Unmapped"]},
                    {"full_name": "acme/empty"},
                    {"full_name": "acme/muted"},
                ],
            }
        ],
    }

    view = report_view(stored)

    rows = {row["full_name"]: row for row in view["orgs"][0]["repos"]}
    assert rows["acme/mapped"]["maintainer_labels"] == [
        {"name": "Ada Lovelace", "past_contributor": False},
        {"name": "bea.slack", "past_contributor": False},
        {"name": "Cara", "past_contributor": False},
    ]
    assert rows["acme/recorded"]["maintainer_labels"] == [
        {"name": "Ada Lovelace", "past_contributor": False}
    ]
    assert rows["acme/owners"]["maintainer_labels"] == [
        {"name": "old.owner", "past_contributor": True},
        {"name": "Unmapped", "past_contributor": True},
    ]
    assert rows["acme/empty"]["maintainer_labels"] == []
    # Muted people stay visible. The column names maintainers and does not mention them.
    assert rows["acme/muted"]["maintainer_labels"] == [
        {"name": "Dana Slack", "past_contributor": False}
    ]
    for repo in stored["orgs"][0]["repos"]:
        assert "maintainer_labels" not in repo


def test_report_view_maintainer_labels_collapses_duplicate_logins(monkeypatch):
    monkeypatch.setattr("services.stale_repo_service.load_archive_decisions", lambda: {})
    monkeypatch.setattr("services.stale_repo_service.load_dm_history", lambda: {})
    monkeypatch.setattr(
        "services.stale_repo_service._stored_repos_by_name",
        lambda: {
            "acme/dups": {
                "full_name": "acme/dups",
                "maintainer_display_logins": ["Ada", "ada", "ADA"],
            },
            "acme/unmapped_dups": {
                "full_name": "acme/unmapped_dups",
                "maintainer_display_logins": ["Bob", "bob"],
            },
        },
    )
    monkeypatch.setattr(
        "services.stale_repo_service.maintainer_slack_mappings_store.get_all",
        lambda: [
            {
                "github_login_normalized": "ada",
                "slack_display_name": "Ada Lovelace",
            },
        ],
    )
    stored = {
        "inactive_days": 30,
        "orgs": [
            {
                "org": "acme",
                "repos": [
                    {"full_name": "acme/dups"},
                    {"full_name": "acme/unmapped_dups"},
                ],
            }
        ],
    }

    view = report_view(stored)

    rows = {row["full_name"]: row for row in view["orgs"][0]["repos"]}
    assert rows["acme/dups"]["maintainer_labels"] == [
        {"name": "Ada Lovelace", "past_contributor": False}
    ]
    assert rows["acme/unmapped_dups"]["maintainer_labels"] == [
        {"name": "Bob", "past_contributor": False}
    ]


def test_report_view_maintainer_labels_skips_blank_display_logins_and_falls_back_to_historical_owners(monkeypatch):
    monkeypatch.setattr("services.stale_repo_service.load_archive_decisions", lambda: {})
    monkeypatch.setattr("services.stale_repo_service.load_dm_history", lambda: {})
    monkeypatch.setattr(
        "services.stale_repo_service._stored_repos_by_name",
        lambda: {
            "acme/blank_logins": {
                "full_name": "acme/blank_logins",
                "maintainer_display_logins": ["  ", ""],
            },
        },
    )
    monkeypatch.setattr(
        "services.stale_repo_service.maintainer_slack_mappings_store.get_all",
        lambda: [],
    )
    stored = {
        "inactive_days": 30,
        "orgs": [
            {
                "org": "acme",
                "repos": [
                    {
                        "full_name": "acme/blank_logins",
                        "historical_owner_logins": ["HistoricalOwner", "  "],
                    },
                ],
            }
        ],
    }

    view = report_view(stored)

    rows = {row["full_name"]: row for row in view["orgs"][0]["repos"]}
    assert rows["acme/blank_logins"]["maintainer_labels"] == [
        {"name": "HistoricalOwner", "past_contributor": True}
    ]


def test_report_view_maintainer_labels_falls_back_when_mapping_has_no_slack_names(monkeypatch):
    monkeypatch.setattr("services.stale_repo_service.load_archive_decisions", lambda: {})
    monkeypatch.setattr("services.stale_repo_service.load_dm_history", lambda: {})
    monkeypatch.setattr(
        "services.stale_repo_service._stored_repos_by_name",
        lambda: {
            "acme/repo": {
                "full_name": "acme/repo",
                "maintainer_display_logins": ["UserNoName"],
            },
        },
    )
    monkeypatch.setattr(
        "services.stale_repo_service.maintainer_slack_mappings_store.get_all",
        lambda: [
            {
                "github_login_normalized": "usernoname",
                "slack_display_name": "  ",
                "slack_username": "",
            },
        ],
    )
    stored = {
        "inactive_days": 30,
        "orgs": [
            {
                "org": "acme",
                "repos": [{"full_name": "acme/repo"}],
            }
        ],
    }

    view = report_view(stored)

    rows = {row["full_name"]: row for row in view["orgs"][0]["repos"]}
    assert rows["acme/repo"]["maintainer_labels"] == [
        {"name": "UserNoName", "past_contributor": False}
    ]


def test_report_view_maintainer_labels_handles_mappings_store_exception(monkeypatch):
    monkeypatch.setattr("services.stale_repo_service.load_archive_decisions", lambda: {})
    monkeypatch.setattr("services.stale_repo_service.load_dm_history", lambda: {})
    monkeypatch.setattr(
        "services.stale_repo_service._stored_repos_by_name",
        lambda: {
            "acme/repo": {
                "full_name": "acme/repo",
                "maintainer_display_logins": ["DevOne"],
            },
        },
    )

    def _failing_get_all():
        raise RuntimeError("GCS storage error")

    monkeypatch.setattr(
        "services.stale_repo_service.maintainer_slack_mappings_store.get_all",
        _failing_get_all,
    )
    stored = {
        "inactive_days": 30,
        "orgs": [
            {
                "org": "acme",
                "repos": [{"full_name": "acme/repo"}],
            }
        ],
    }

    view = report_view(stored)

    rows = {row["full_name"]: row for row in view["orgs"][0]["repos"]}
    assert rows["acme/repo"]["maintainer_labels"] == [
        {"name": "DevOne", "past_contributor": False}
    ]


def test_report_view_maintainer_labels_ignores_mapping_missing_github_login(monkeypatch):
    monkeypatch.setattr("services.stale_repo_service.load_archive_decisions", lambda: {})
    monkeypatch.setattr("services.stale_repo_service.load_dm_history", lambda: {})
    monkeypatch.setattr(
        "services.stale_repo_service._stored_repos_by_name",
        lambda: {
            "acme/repo": {
                "full_name": "acme/repo",
                "maintainer_display_logins": ["DevTwo"],
            },
        },
    )
    monkeypatch.setattr(
        "services.stale_repo_service.maintainer_slack_mappings_store.get_all",
        lambda: [
            {"slack_display_name": "No Key Dev"},
            {"github_login_normalized": "  ", "slack_display_name": "Blank Key Dev"},
            {"github_login_normalized": None, "slack_display_name": "None Key Dev"},
        ],
    )
    stored = {
        "inactive_days": 30,
        "orgs": [
            {
                "org": "acme",
                "repos": [{"full_name": "acme/repo"}],
            }
        ],
    }

    view = report_view(stored)

    rows = {row["full_name"]: row for row in view["orgs"][0]["repos"]}
    assert rows["acme/repo"]["maintainer_labels"] == [
        {"name": "DevTwo", "past_contributor": False}
    ]


def test_report_view_does_not_mutate_stored_repo_dict(monkeypatch):
    monkeypatch.setattr("services.stale_repo_service.load_archive_decisions", lambda: {})
    monkeypatch.setattr("services.stale_repo_service.load_dm_history", lambda: {})
    monkeypatch.setattr(
        "services.stale_repo_service._stored_repos_by_name",
        lambda: {},
    )
    monkeypatch.setattr(
        "services.stale_repo_service.maintainer_slack_mappings_store.get_all",
        lambda: [],
    )
    repo_dict = {"full_name": "acme/unmodified", "historical_owner_logins": ["Owner"]}
    stored = {
        "inactive_days": 30,
        "orgs": [
            {
                "org": "acme",
                "repos": [repo_dict],
            }
        ],
    }

    view = report_view(stored)

    assert "maintainer_labels" not in repo_dict
    assert view["orgs"][0]["repos"][0]["maintainer_labels"] == [
        {"name": "Owner", "past_contributor": True}
    ]


def test_report_view_joins_archive_answers_without_storing_them(monkeypatch):
    monkeypatch.setattr(
        "services.stale_repo_service.load_archive_decisions",
        lambda: {
            "acme/old": {
                "decision": "archive",
                "decided_by_github_login": "Ada",
                "decided_at": "2026-10-16T01:00:00",
            }
        },
    )
    stored = {
        "inactive_days": 30,
        "orgs": [{"org": "acme", "repos": [{"full_name": "acme/old"}, {"full_name": "acme/new"}]}],
    }

    view = report_view(stored)

    confirmed = view["orgs"][0]["repos"][0]
    waiting = view["orgs"][0]["repos"][1]
    assert confirmed["archive_status"] == "archive"
    assert confirmed["archive_decided_by"] == "Ada"
    assert confirmed["archive_decided_at"] == "2026-10-16T01:00:00"
    assert waiting["archive_status"] == "pending"
    assert waiting["archive_decided_by"] is None
    assert "archive_status" not in stored["orgs"][0]["repos"][0]


def test_stale_report_lives_only_on_the_admin_router():
    from routers import stale_repos
    from routers.stale_repos import admin_get_stale_repos, save_stale_days

    assert not hasattr(stale_repos, "router")
    admin = _route_map(stale_repos.admin_router)
    assert ("", "GET") in admin or ("/", "GET") in admin
    assert ("/settings", "PATCH") in admin
    assert ("/refresh", "POST") in admin
    assert "live" not in signature(admin_get_stale_repos).parameters
    admin_dep = signature(admin_get_stale_repos).parameters["_admin"].default
    assert getattr(admin_dep, "dependency", None) is get_admin_user
    settings_dep = signature(save_stale_days).parameters["admin_user"].default
    assert getattr(settings_dep, "dependency", None) is get_admin_user


def test_stale_channel_alert_mentions_maintainers(monkeypatch):
    monkeypatch.setattr(
        "services.stale_repo_service._stored_repos_by_name",
        lambda: {"acme/old": {"full_name": "acme/old", "maintainer_display_logins": ["Ada", "Bee"]}},
    )
    monkeypatch.setattr(
        "services.maintainer_slack_mentions.slack_maintainer_mentions_for_repo",
        lambda repo: "<@UADA> <@UBEE>",
    )
    blocks = slack_blocks_for_org(
        "acme",
        30,
        [
            {
                "full_name": "acme/old",
                "html_url": "https://github.com/acme/old",
                "days_inactive": 40,
                "open_security_issues": 0,
            },
            {
                "full_name": "acme/quiet",
                "html_url": "https://github.com/acme/quiet",
                "days_inactive": 50,
                "open_security_issues": 0,
            },
        ],
    )
    body = "\n".join(
        block["text"]["text"] for block in blocks if block.get("type") == "section" and "text" in block
    )
    old = next(line for line in body.splitlines() if "acme/old" in line)
    quiet = next(line for line in body.splitlines() if "acme/quiet" in line)
    assert "<@UADA> <@UBEE>" in old
    assert "<@" not in quiet
    assert "no mapped maintainer, so no DM was sent" in quiet
    assert "People named on a line will be asked in their Dependonme scan DM." in body
    assert all("accessory" not in block for block in blocks)


def test_stale_alert_is_a_reply_on_the_scan_thread(monkeypatch):
    monkeypatch.setattr(
        "services.stale_repo_service._stored_repos_by_name",
        lambda: {},
    )
    monkeypatch.setattr(
        "services.org_scan_slack_digest.org_scan_parent_thread",
        lambda settings, org: ("CSCAN", "1700000000.000100"),
    )

    class Notify:
        def __init__(self):
            self.calls = []

        def _resolve_slack_bot_token(self):
            return "xoxb-test", None

        async def send_message_to_slack_channel_blocks(
            self, token, channel, text, blocks, thread_ts=None
        ):
            self.calls.append((channel, thread_ts, text))
            return True, "", "1", channel

    notify = Notify()
    service = StaleRepoService(SimpleNamespace(), None, notify)
    repos = [{"full_name": "acme/old", "html_url": "https://github.com/acme/old", "days_inactive": 40}]
    asyncio.run(service._post_slack_alerts(30, [{"org": "acme", "repos": repos}]))
    assert notify.calls == [(
        "CSCAN",
        "1700000000.000100",
        "Stale repositories in acme: 1 with no push for more than 30 days.",
    )]


def test_stale_alert_uses_the_scan_channel_when_no_thread_exists(monkeypatch):
    monkeypatch.setattr("services.stale_repo_service._stored_repos_by_name", lambda: {})
    monkeypatch.setattr(
        "services.org_scan_slack_digest.org_scan_parent_thread",
        lambda settings, org: (None, None),
    )
    monkeypatch.setattr(
        "services.org_scan_slack_digest.slack_org_scan_channel_for_org",
        lambda settings, org: "#dependonme-scans",
    )

    class Notify:
        def __init__(self):
            self.calls = []

        def _resolve_slack_bot_token(self):
            return "xoxb-test", None

        async def send_message_to_slack_channel_blocks(
            self, token, channel, text, blocks, thread_ts=None
        ):
            self.calls.append((channel, thread_ts))
            return True, "", "1", channel

    notify = Notify()
    service = StaleRepoService(SimpleNamespace(), None, notify)
    asyncio.run(
        service._post_slack_alerts(
            30,
            [{"org": "acme", "repos": [{"full_name": "acme/old", "days_inactive": 40}]}],
        )
    )
    assert notify.calls == [("#dependonme-scans", None)]


def _stale(name, days=40, issues=0):
    return {
        "full_name": name,
        "html_url": f"https://github.com/{name}",
        "days_inactive": days,
        "open_security_issues": issues,
    }


def test_stale_alert_asks_maintainers_to_confirm_archiving(monkeypatch):
    monkeypatch.setattr(
        "services.stale_repo_service._stored_repos_by_name",
        lambda: {"acme/old": {"full_name": "acme/old", "maintainer_display_logins": ["Ada"]}},
    )
    monkeypatch.setattr(
        "services.maintainer_slack_mentions.slack_maintainer_mentions_for_repo",
        lambda repo: "<@UADA>",
    )
    monkeypatch.setattr(
        "services.stale_repo_service.load_archive_decisions",
        lambda: {
            "acme/kept": {"decision": "keep", "decided_by_slack_user_id": "UBEE"},
            "acme/done": {
                "decision": "archive",
                "decided_by_github_login": "Cee",
                "decided_at": "2026-10-16T00:00:00",
            },
        },
    )

    messages = slack_archive_messages_for_org(
        "acme", 30, [_stale("acme/old"), _stale("acme/kept"), _stale("acme/done")]
    )

    assert len(messages) == 1
    blocks, names = messages[0]
    assert names == ["acme/old", "acme/kept", "acme/done"]
    assert "confirm whether it can be archived" in blocks[1]["text"]["text"]
    old = next(b for b in blocks if "acme/old" in b.get("text", {}).get("text", ""))
    assert "<@UADA>" in old["text"]["text"]
    assert old["block_id"] == "stale_archive:acme/old"
    assert old["accessory"]["action_id"] == STALE_ARCHIVE_SELECT_ACTION_ID
    values = [o["value"] for o in old["accessory"]["options"]]
    assert values == ["archive", "keep"]
    assert all(len(value) <= 150 for value in values)
    kept = next(b for b in blocks if "acme/kept" in b.get("text", {}).get("text", ""))
    assert "kept active by <@UBEE>" in kept["text"]["text"]
    assert "accessory" not in kept
    done = next(b for b in blocks if "acme/done" in b.get("text", {}).get("text", ""))
    assert "Confirmed to archive by Cee" in done["text"]["text"]
    assert "accessory" not in done


def test_long_stale_alerts_continue_in_more_messages(monkeypatch):
    monkeypatch.setattr("services.stale_repo_service._stored_repos_by_name", lambda: {})
    monkeypatch.setattr("services.stale_repo_service.load_archive_decisions", lambda: {})
    repos = [_stale(f"acme/repo-{i:03d}") for i in range(230)]

    messages = slack_archive_messages_for_org("acme", 30, repos)

    assert all(len(blocks) <= 50 for blocks, _names in messages)
    assert messages[0][0][0]["type"] == "header"
    with_menus = [b for blocks, _names in messages for b in blocks if b.get("accessory")]
    assert len(with_menus) == 200
    assert len({b["block_id"] for b in with_menus}) == 200
    assert sum(len(names) for _blocks, names in messages) == 200
    assert "And 30 more" in messages[-1][0][-1]["elements"][0]["text"]


def test_channel_alert_has_no_archive_menu(monkeypatch):
    monkeypatch.setattr("services.stale_repo_service._stored_repos_by_name", lambda: {})
    monkeypatch.setattr(
        "services.org_scan_slack_digest.org_scan_parent_thread",
        lambda settings, org: ("CSCAN", "1700000000.000100"),
    )

    class Notify:
        def __init__(self):
            self.calls = []

        def _resolve_slack_bot_token(self):
            return "xoxb-test", None

        async def send_message_to_slack_channel_blocks(
            self, token, channel, text, blocks, thread_ts=None
        ):
            self.calls.append((channel, thread_ts, blocks, text))
            return True, "", "9.1", "CSCAN"

    notify = Notify()
    service = StaleRepoService(SimpleNamespace(slack_app_token="xapp-test"), None, notify)
    asyncio.run(service._post_slack_alerts(30, [{"org": "acme", "repos": [_stale("acme/old")]}]))

    channel, thread_ts, blocks, text = notify.calls[0]
    assert channel == "CSCAN"
    assert thread_ts == "1700000000.000100"
    assert "Dependonme DM" not in text
    assert "no mapped maintainer, so no DM was sent" in str(blocks)
    assert all("accessory" not in block for block in blocks)
    assert "Archive this repo?" not in str(blocks)


def _maintainer_ids(repo):
    mapping = {"Ada": "UADA", "Bee": "UBEE"}
    return [
        mapping[login]
        for login in (repo.get("maintainer_display_logins") or [])
        if login in mapping
    ]


def test_stale_alert_dms_each_mapped_maintainer_only_their_repos(monkeypatch):
    stored = {
        "acme/old": {"full_name": "acme/old", "maintainer_display_logins": ["Ada"]},
        "acme/quiet": {"full_name": "acme/quiet", "maintainer_display_logins": ["Bee"]},
        "acme/nomap": {"full_name": "acme/nomap", "maintainer_display_logins": ["Cee"]},
        "beta/old": {"full_name": "beta/old", "maintainer_display_logins": ["Ada"]},
    }
    monkeypatch.setattr("services.stale_repo_service._stored_repos_by_name", lambda: stored)
    monkeypatch.setattr("services.stale_repo_service.load_archive_decisions", lambda: {})
    monkeypatch.setattr(
        "services.org_scan_slack_digest.org_scan_parent_thread",
        lambda settings, org: ("CSCAN", "1700000000.000100"),
    )
    monkeypatch.setattr(
        "services.maintainer_slack_mentions.slack_maintainer_slack_user_ids_for_repo",
        _maintainer_ids,
    )
    monkeypatch.setattr(
        "services.maintainer_slack_mentions.slack_maintainer_mentions_for_repo",
        lambda repo: " ".join(f"<@{sid}>" for sid in _maintainer_ids(repo)),
    )

    async def no_sleep(_seconds):
        return None

    monkeypatch.setattr(asyncio, "sleep", no_sleep)

    class Notify:
        def __init__(self):
            self.channel_calls = []
            self.dms = []

        def _resolve_slack_bot_token(self):
            return "xoxb-test", None

        async def send_message_to_slack_channel_blocks(
            self, token, channel, text, blocks, thread_ts=None
        ):
            self.channel_calls.append(blocks)
            return True, "", "1", channel

        async def send_bot_dm_blocks_to_slack_user_id(self, token, slack_user_id, text, blocks):
            self.dms.append((slack_user_id, text, blocks))
            return True, ""

    notify = Notify()
    service = StaleRepoService(SimpleNamespace(slack_app_token="xapp-test"), None, notify)
    orgs = [
        {
            "org": "acme",
            "repos": [_stale("acme/old"), _stale("acme/quiet"), _stale("acme/nomap"), _stale("acme/missing")],
        },
        {"org": "beta", "repos": [_stale("beta/old")]},
    ]
    asyncio.run(service._post_slack_alerts(30, orgs))

    assert len(notify.channel_calls) == 2
    for blocks in notify.channel_calls:
        assert all("accessory" not in block for block in blocks)
    assert notify.dms == []

    plan = plan_stale_scan_dms(service.settings, orgs, inactive_days=30)
    by_user = {slack_user_id: entry["messages"] for slack_user_id, entry in plan.items()}
    assert set(by_user) == {"UADA", "UBEE"}

    ada_lines = [
        block.get("text", {}).get("text", "")
        for _text, blocks, _names in by_user["UADA"]
        for block in blocks
        if isinstance(block.get("text"), dict)
    ]
    assert any("acme/old" in line for line in ada_lines)
    assert any("beta/old" in line for line in ada_lines)
    assert not any("acme/quiet" in line or "acme/nomap" in line or "acme/missing" in line for line in ada_lines)
    ada_menus = [block for _text, blocks, _names in by_user["UADA"] for block in blocks if block.get("accessory")]
    assert {block["block_id"] for block in ada_menus} == {"stale_archive:acme/old", "stale_archive:beta/old"}
    assert all("Archive this repo?" in text for text, _blocks, _names in by_user["UADA"])

    bee_lines = [
        block.get("text", {}).get("text", "")
        for _text, blocks, _names in by_user["UBEE"]
        for block in blocks
        if isinstance(block.get("text"), dict)
    ]
    assert any("acme/quiet" in line for line in bee_lines)
    assert not any("acme/old" in line or "beta/old" in line for line in bee_lines)
    assert "sent_ids" not in plan["UADA"]
    assert plan["UADA"]["orgs"] == {"acme", "beta"}
    assert plan["UBEE"]["orgs"] == {"acme"}


def test_test_user_setting_sends_every_stale_row_to_the_test_member_only(monkeypatch):
    stored = {
        "acme/old": {"full_name": "acme/old", "maintainer_display_logins": ["Ada", "Bee"]},
        "acme/quiet": {"full_name": "acme/quiet", "maintainer_display_logins": ["Bee"]},
        "acme/nomap": {"full_name": "acme/nomap", "maintainer_display_logins": ["Cee"]},
        "beta/old": {"full_name": "beta/old", "maintainer_display_logins": ["Ada"]},
    }
    monkeypatch.setattr("services.stale_repo_service.load_archive_decisions", lambda: {})
    monkeypatch.setattr(
        "services.maintainer_slack_mentions.slack_maintainer_slack_user_ids_for_repo",
        _maintainer_ids,
    )
    monkeypatch.setattr(
        "services.maintainer_slack_mentions.slack_maintainer_mentions_for_repo",
        lambda repo: " ".join(f"<@{sid}>" for sid in _maintainer_ids(repo)),
    )
    orgs = [
        {"org": "acme", "repos": [_stale("acme/old"), _stale("acme/quiet"), _stale("acme/nomap")]},
        {"org": "beta", "repos": [_stale("beta/old")]},
    ]
    settings = SimpleNamespace(slack_app_token="xapp-test", slack_org_scan_dm_test_user_id="UTEST")

    plan = plan_stale_scan_dms(settings, orgs, inactive_days=30, contacts_by_name=stored)

    assert set(plan) == {"UTEST"}
    assert plan["UTEST"]["repo_count"] == 3
    assert plan["UTEST"]["orgs"] == {"acme", "beta"}
    menus = [
        block["block_id"]
        for _text, blocks, _names in plan["UTEST"]["messages"]
        for block in blocks
        if block.get("accessory")
    ]
    assert sorted(menus) == [
        "stale_archive:acme/old",
        "stale_archive:acme/quiet",
        "stale_archive:beta/old",
    ]


def test_a_failed_stale_dm_still_reaches_the_next_maintainer(monkeypatch):
    stored = {
        "acme/old": {"full_name": "acme/old", "maintainer_display_logins": ["Ada"]},
        "acme/quiet": {"full_name": "acme/quiet", "maintainer_display_logins": ["Bee"]},
        "beta/old": {"full_name": "beta/old", "maintainer_display_logins": ["Ada"]},
    }
    monkeypatch.setattr("services.stale_repo_service._stored_repos_by_name", lambda: stored)
    monkeypatch.setattr("services.stale_repo_service.load_archive_decisions", lambda: {})
    monkeypatch.setattr(
        "services.org_scan_slack_digest.org_scan_parent_thread",
        lambda settings, org: (None, None),
    )
    monkeypatch.setattr(
        "services.org_scan_slack_digest.slack_org_scan_channel_for_org",
        lambda settings, org: "#dependonme-scans",
    )
    monkeypatch.setattr(
        "services.maintainer_slack_mentions.slack_maintainer_slack_user_ids_for_repo",
        _maintainer_ids,
    )
    monkeypatch.setattr(
        "services.maintainer_slack_mentions.slack_maintainer_mentions_for_repo",
        lambda repo: "",
    )

    async def no_sleep(_seconds):
        return None

    monkeypatch.setattr(asyncio, "sleep", no_sleep)

    class Notify:
        def __init__(self):
            self.channel_posts = 0
            self.dms = []

        def _resolve_slack_bot_token(self):
            return "xoxb-test", None

        async def send_message_to_slack_channel_blocks(
            self, token, channel, text, blocks, thread_ts=None
        ):
            self.channel_posts += 1
            return True, "", "1", channel

        async def send_bot_dm_blocks_to_slack_user_id(self, token, slack_user_id, text, blocks):
            self.dms.append((slack_user_id, text))
            if slack_user_id == "UADA":
                raise RuntimeError("slack down")
            return True, ""

    notify = Notify()
    service = StaleRepoService(SimpleNamespace(slack_app_token="xapp-test"), None, notify)
    orgs = [
        {"org": "acme", "repos": [_stale("acme/old"), _stale("acme/quiet")]},
        {"org": "beta", "repos": [_stale("beta/old")]},
    ]
    asyncio.run(service._post_slack_alerts(30, orgs))

    assert notify.channel_posts == 2
    assert notify.dms == []

    import services.org_scan_slack_digest as digest

    monkeypatch.setattr(
        "services.stale_repo_service.stale_repos_store.get",
        lambda: {"inactive_days": 30, "orgs": orgs},
    )
    monkeypatch.setattr(digest.org_scan_progress_store, "get", lambda: {})
    asyncio.run(digest.flush_consolidated_org_scan_dms(notify, service.settings, "xoxb-test", {}))

    assert notify.dms[0][0] == "UADA"
    assert "have had no push for more than *30* days" in notify.dms[0][1]
    assert "open issues" not in notify.dms[0][1]
    bee_text = " ".join(text for slack_user_id, text in notify.dms if slack_user_id == "UBEE")
    assert "acme" in bee_text
    assert "beta" not in bee_text
    assert "has had no push for more than *30* days" in bee_text


def test_stale_dm_recipients_follow_the_mapped_maintainers(monkeypatch):
    monkeypatch.setattr(
        "services.stale_repo_service._stored_repos_by_name",
        lambda: {"acme/old": {"full_name": "acme/old", "maintainer_display_logins": ["Ada", "Bee"]}},
    )
    monkeypatch.setattr(
        "services.maintainer_slack_mentions.slack_maintainer_slack_user_ids_for_repo",
        _maintainer_ids,
    )

    grouped = stale_repos_by_slack_user(
        [{"org": "acme", "error": "github down", "repos": [_stale("acme/old")]}, {"org": "beta", "repos": []}]
    )
    assert grouped == {}

    grouped = stale_repos_by_slack_user([{"org": "acme", "repos": [_stale("acme/old"), _stale("acme/missing")]}])
    assert set(grouped) == {"UADA", "UBEE"}
    assert [repo["full_name"] for repo in grouped["UADA"]["acme"]] == ["acme/old"]


def test_old_repo_owners_get_a_heads_up_when_no_maintainer_is_stored(monkeypatch):
    stored = {
        "acme/old": {"full_name": "acme/old", "maintainer_display_logins": ["Ada"]},
        "acme/ancient": {
            "full_name": "acme/ancient",
            "maintainer_display_logins": [],
            "maintainer_opt_out_logins": ["OptedOut"],
        },
    }
    monkeypatch.setattr("services.stale_repo_service._stored_repos_by_name", lambda: stored)
    monkeypatch.setattr("services.stale_repo_service.load_archive_decisions", lambda: {})
    monkeypatch.setattr(
        "services.org_scan_slack_digest.org_scan_parent_thread",
        lambda settings, org: ("CSCAN", "1.0"),
    )
    mapping = {"Ada": "UADA", "OldOwner": "UOLD"}

    def ids(repo):
        return [
            mapping[login]
            for login in (repo.get("maintainer_display_logins") or [])
            if login in mapping
        ]

    monkeypatch.setattr(
        "services.maintainer_slack_mentions.slack_maintainer_slack_user_ids_for_repo",
        ids,
    )
    monkeypatch.setattr(
        "services.maintainer_slack_mentions.slack_maintainer_mentions_for_repo",
        lambda repo: " ".join(f"<@{sid}>" for sid in ids(repo)),
    )

    report = {
        "inactive_days": 30,
        "orgs": [
            {
                "org": "acme",
                "repos": [{"full_name": "acme/old"}, {"full_name": "acme/ancient"}],
            }
        ],
    }
    saved = {}
    monkeypatch.setattr("services.stale_repo_service.load_report", lambda: report)
    monkeypatch.setattr("services.stale_repo_service.patch_report", lambda updates: saved.update(updates))

    class GitHub:
        def __init__(self):
            self.calls = []

        async def get_org_scan_token(self, org):
            return "ghs-test"

        async def list_repo_all_time_contributor_logins(self, owner, repo, token, *, limit=10):
            self.calls.append(f"{owner}/{repo}")
            return ["dependabot[bot]", "excluded-bot", "OldOwner", "OptedOut"]

    github = GitHub()

    class Notify:
        def __init__(self):
            self.channel = []
            self.dms = []

        def _resolve_slack_bot_token(self):
            return "xoxb-test", None

        async def send_message_to_slack_channel_blocks(
            self, token, channel, text, blocks, thread_ts=None
        ):
            self.channel.append(blocks)
            return True, "", "1", channel

        async def send_bot_dm_blocks_to_slack_user_id(self, token, slack_user_id, text, blocks):
            self.dms.append((slack_user_id, text, blocks))
            return True, ""

    notify = Notify()
    service = StaleRepoService(
        SimpleNamespace(
            org_scan_excluded_github_logins=["excluded-bot"],
            slack_app_token="xapp-test",
        ),
        github,
        notify,
    )
    ancient = _stale("acme/ancient")
    orgs = [{"org": "acme", "repos": [_stale("acme/old"), ancient]}]
    asyncio.run(service._post_slack_alerts(30, orgs))

    assert github.calls == ["acme/ancient"]
    assert ancient["historical_owner_logins"] == ["OldOwner"]
    assert saved["historical_owner_logins"]["acme/ancient"] == ["OldOwner"]
    assert "orgs" not in saved
    channel_text = "\n".join(
        block.get("text", {}).get("text", "")
        for blocks in notify.channel
        for block in blocks
        if isinstance(block.get("text"), dict)
    )
    assert "<@UOLD>" in channel_text
    assert "dependabot" not in channel_text
    assert "listed here only" in channel_text
    assert "heads-up" not in channel_text.lower()
    assert notify.dms == []
    plan = plan_stale_scan_dms(service.settings, orgs, inactive_days=30)
    assert set(plan) == {"UADA"}
    ada_blocks = [block for _text, blocks, _names in plan["UADA"]["messages"] for block in blocks]
    ada_menus = [block for block in ada_blocks if block.get("accessory")]
    assert [block["block_id"] for block in ada_menus] == ["stale_archive:acme/old"]
    ada_lines = [
        block.get("text", {}).get("text", "")
        for block in ada_blocks
        if isinstance(block.get("text"), dict)
    ]
    assert not any("acme/ancient" in line for line in ada_lines)


def test_a_failed_owner_lookup_does_not_dm_the_saved_old_repo_owner(monkeypatch):
    monkeypatch.setattr("services.stale_repo_service._stored_repos_by_name", lambda: {})
    monkeypatch.setattr("services.stale_repo_service.load_archive_decisions", lambda: {})
    monkeypatch.setattr(
        "services.org_scan_slack_digest.org_scan_parent_thread",
        lambda settings, org: (None, None),
    )
    monkeypatch.setattr(
        "services.org_scan_slack_digest.slack_org_scan_channel_for_org",
        lambda settings, org: "#dependonme-scans",
    )
    monkeypatch.setattr(
        "services.maintainer_slack_mentions.slack_maintainer_slack_user_ids_for_repo",
        lambda repo: ["UOLD"] if "OldOwner" in (repo.get("maintainer_display_logins") or []) else [],
    )
    monkeypatch.setattr(
        "services.maintainer_slack_mentions.slack_maintainer_mentions_for_repo",
        lambda repo: "",
    )

    class GitHub:
        async def get_org_scan_token(self, org):
            raise AssertionError("saved owners must not ask GitHub for a token")

        async def list_repo_all_time_contributor_logins(self, owner, repo, token, *, limit=10):
            raise AssertionError("saved owners must not be fetched again")

    class Notify:
        def __init__(self):
            self.dms = []

        def _resolve_slack_bot_token(self):
            return "xoxb-test", None

        async def send_message_to_slack_channel_blocks(
            self, token, channel, text, blocks, thread_ts=None
        ):
            return True, "", "1", channel

        async def send_bot_dm_blocks_to_slack_user_id(self, token, slack_user_id, text, blocks):
            self.dms.append((slack_user_id, text, blocks))
            return True, ""

    notify = Notify()
    service = StaleRepoService(SimpleNamespace(org_scan_excluded_github_logins=[]), GitHub(), notify)
    ancient = _stale("acme/ancient")
    ancient["historical_owner_logins"] = ["OldOwner"]
    orgs = [{"org": "acme", "repos": [ancient]}]
    asyncio.run(service._post_slack_alerts(30, orgs))

    assert ancient["historical_owner_logins"] == ["OldOwner"]
    assert notify.dms == []
    plan = plan_stale_scan_dms(
        SimpleNamespace(slack_app_token="xapp-test"), orgs, inactive_days=30
    )
    assert plan == {}


def test_archive_dms_skip_answered_repos_and_still_ask_unanswered(monkeypatch):
    monkeypatch.setattr(
        "services.stale_repo_service._stored_repos_by_name",
        lambda: {
            "acme/old": {"full_name": "acme/old", "maintainer_display_logins": ["Ada"]},
            "acme/quiet": {"full_name": "acme/quiet", "maintainer_display_logins": ["Ada"]},
            "acme/fresh": {"full_name": "acme/fresh", "maintainer_display_logins": ["Bee"]},
        },
    )
    monkeypatch.setattr(
        "services.stale_repo_service.load_archive_decisions",
        lambda: {"acme/old": {"decision": "keep", "decided_by_github_login": "Ada"}},
    )
    monkeypatch.setattr(
        "services.org_scan_slack_digest.org_scan_parent_thread",
        lambda settings, org: (None, None),
    )
    monkeypatch.setattr(
        "services.org_scan_slack_digest.slack_org_scan_channel_for_org",
        lambda settings, org: "#dependonme-scans",
    )
    monkeypatch.setattr(
        "services.maintainer_slack_mentions.slack_maintainer_slack_user_ids_for_repo",
        _maintainer_ids,
    )
    monkeypatch.setattr(
        "services.maintainer_slack_mentions.slack_maintainer_mentions_for_repo",
        lambda repo: " ".join(f"<@{sid}>" for sid in _maintainer_ids(repo)),
    )

    class Notify:
        def __init__(self):
            self.dms = []

        def _resolve_slack_bot_token(self):
            return "xoxb-test", None

        async def send_message_to_slack_channel_blocks(
            self, token, channel, text, blocks, thread_ts=None
        ):
            return True, "", "1", channel

        async def send_bot_dm_blocks_to_slack_user_id(self, token, slack_user_id, text, blocks):
            names = [
                block.get("text", {}).get("text", "")
                for block in blocks
                if isinstance(block.get("text"), dict)
            ]
            self.dms.append((slack_user_id, text, names))
            return True, ""

    notify = Notify()
    service = StaleRepoService(SimpleNamespace(slack_app_token="xapp-test"), None, notify)
    orgs = [{
        "org": "acme",
        "repos": [_stale("acme/old"), _stale("acme/quiet"), _stale("acme/fresh")],
    }]
    asyncio.run(service._post_slack_alerts(30, orgs))

    assert notify.dms == []
    plan = plan_stale_scan_dms(service.settings, orgs, inactive_days=30)
    assert set(plan) == {"UADA", "UBEE"}
    text, blocks, _repo_names = plan["UADA"]["messages"][0]
    names = [
        block.get("text", {}).get("text", "")
        for block in blocks
        if isinstance(block.get("text"), dict)
    ]
    assert "1 with no push" in text
    assert any("acme/quiet" in line for line in names)
    assert not any("acme/old" in line or "acme/fresh" in line for line in names)
    fresh_lines = [
        block.get("text", {}).get("text", "")
        for _text, fresh_blocks, _names in plan["UBEE"]["messages"]
        for block in fresh_blocks
        if isinstance(block.get("text"), dict)
    ]
    assert any("acme/fresh" in line for line in fresh_lines)


def test_refresh_sends_no_dms_and_the_next_scan_asks_unanswered_repos(monkeypatch):
    """Admin refresh replaces the report and posts the channel list. It does not DM.

    Unanswered repositories are asked again on the next scan, so a sent-once record is
    not part of the saved document. Refresh also does not write the DM log.
    """
    dm_log_calls = []
    monkeypatch.setattr(
        "services.stale_repo_service.append_dm_log",
        lambda events: dm_log_calls.append(events),
    )
    holder = {
        "doc": {
            "inactive_days": 30,
            "stale_archive_dm_sent": ["UADA|acme/quiet"],
            "orgs": [],
        }
    }
    monkeypatch.setattr(
        "services.stale_repo_service.stale_repos_store.get",
        lambda: dict(holder["doc"]),
    )
    monkeypatch.setattr(
        "services.stale_repo_service.stale_repos_store.set",
        lambda doc: holder.__setitem__("doc", dict(doc)),
    )
    monkeypatch.setattr("services.stale_repo_service.patch_report", lambda updates: holder["doc"])
    monkeypatch.setattr(
        "services.stale_repo_service._stored_repos_by_name",
        lambda: {
            "acme/quiet": {"full_name": "acme/quiet", "maintainer_display_logins": ["Ada"]},
            "acme/also": {"full_name": "acme/also", "maintainer_display_logins": ["Bee"]},
        },
    )
    monkeypatch.setattr("services.stale_repo_service.load_archive_decisions", lambda: {})
    monkeypatch.setattr(
        "services.maintainer_slack_mentions.slack_maintainer_slack_user_ids_for_repo",
        _maintainer_ids,
    )
    monkeypatch.setattr(
        "services.maintainer_slack_mentions.slack_maintainer_mentions_for_repo",
        lambda repo: "<@UADA>",
    )
    monkeypatch.setattr(
        "services.org_scan_slack_digest.org_scan_parent_thread",
        lambda settings, org: (None, None),
    )
    monkeypatch.setattr(
        "services.org_scan_slack_digest.slack_org_scan_channel_for_org",
        lambda settings, org: "#dependonme-scans",
    )
    monkeypatch.setattr("services.stale_repo_service.datetime", _FrozenDateTime)

    class Notify:
        def __init__(self):
            self.dms = []
            self.channel_posts = 0

        def _resolve_slack_bot_token(self):
            return "xoxb-test", None

        async def send_message_to_slack_channel_blocks(
            self, token, channel, text, blocks, thread_ts=None
        ):
            self.channel_posts += 1
            return True, "", "1", channel

        async def send_bot_dm_blocks_to_slack_user_id(self, token, slack_user_id, text, blocks):
            self.dms.append((slack_user_id, text, blocks))
            return True, ""

    notify = Notify()
    service = StaleRepoService(
        SimpleNamespace(slack_app_token="xapp-test", org_scan_github_orgs=["acme"]),
        None,
        notify,
    )
    listing = {
        "acme": [
            _repo("acme/quiet", 90),
            _repo("acme/also", 90),
        ]
    }

    asyncio.run(
        service.apply_listings(
            ["acme"],
            listing,
            inactive_days=30,
            post_slack=True,
            fetch_github_alerts=False,
        )
    )

    assert "stale_archive_dm_sent" not in holder["doc"]
    assert notify.dms == []
    assert notify.channel_posts == 1
    assert dm_log_calls == []
    plan = plan_stale_scan_dms(
        service.settings,
        holder["doc"]["orgs"],
        inactive_days=holder["doc"]["inactive_days"],
    )
    assert set(plan) == {"UADA", "UBEE"}

    asyncio.run(
        service.apply_listings(
            ["acme"],
            listing,
            inactive_days=60,
            post_slack=True,
            fetch_github_alerts=False,
        )
    )

    assert notify.dms == []
    assert notify.channel_posts == 2
    again = plan_stale_scan_dms(
        service.settings,
        holder["doc"]["orgs"],
        inactive_days=holder["doc"]["inactive_days"],
    )
    assert set(again) == {"UADA", "UBEE"}


def test_archive_dm_has_no_menu_without_the_slack_app_token(monkeypatch):
    monkeypatch.setattr(
        "services.stale_repo_service._stored_repos_by_name",
        lambda: {"acme/old": {"full_name": "acme/old", "maintainer_display_logins": ["Ada"]}},
    )
    monkeypatch.setattr("services.stale_repo_service.load_archive_decisions", lambda: {})
    monkeypatch.setattr(
        "services.org_scan_slack_digest.org_scan_parent_thread",
        lambda settings, org: (None, None),
    )
    monkeypatch.setattr(
        "services.org_scan_slack_digest.slack_org_scan_channel_for_org",
        lambda settings, org: "#dependonme-scans",
    )
    monkeypatch.setattr(
        "services.maintainer_slack_mentions.slack_maintainer_slack_user_ids_for_repo",
        _maintainer_ids,
    )
    monkeypatch.setattr(
        "services.maintainer_slack_mentions.slack_maintainer_mentions_for_repo",
        lambda repo: "<@UADA>",
    )

    class Notify:
        def __init__(self):
            self.dms = []

        def _resolve_slack_bot_token(self):
            return "xoxb-test", None

        async def send_message_to_slack_channel_blocks(
            self, token, channel, text, blocks, thread_ts=None
        ):
            return True, "", "1", channel

        async def send_bot_dm_blocks_to_slack_user_id(self, token, slack_user_id, text, blocks):
            self.dms.append((text, blocks))
            return True, ""

    notify = Notify()
    service = StaleRepoService(SimpleNamespace(slack_app_token=""), None, notify)
    orgs = [{"org": "acme", "repos": [_stale("acme/old")]}]
    asyncio.run(service._post_slack_alerts(30, orgs))

    assert notify.dms == []
    plan = plan_stale_scan_dms(service.settings, orgs, inactive_days=30)
    text, blocks, _repo_names = plan["UADA"]["messages"][0]
    assert "Slack app is connected" in text
    assert "Archive this repo?" not in text
    assert all("accessory" not in block for block in blocks)


def test_long_repo_names_keep_option_values_within_slacks_limit(monkeypatch):
    monkeypatch.setattr("services.stale_repo_service._stored_repos_by_name", lambda: {})
    monkeypatch.setattr("services.stale_repo_service.load_archive_decisions", lambda: {})
    # GitHub's longest owner/repo is 39 + 1 + 100 characters. The old sentence pushed that past 150.
    long_name = ("a" * 39) + "/" + ("b" * 100)

    messages = slack_archive_messages_for_org("a" * 39, 30, [_stale(long_name), _stale("acme/short")])

    rows = [
        block
        for blocks, _names in messages
        for block in blocks
        if block.get("type") == "section" and block.get("accessory")
    ]
    assert len(rows) == 2
    assert rows[0]["block_id"] == f"stale_archive:{long_name}"
    for row in rows:
        for option in row["accessory"]["options"]:
            assert len(option["value"]) <= 150
            assert long_name not in option["value"]


def test_a_name_that_cannot_fit_in_a_block_id_skips_only_its_menu(monkeypatch):
    monkeypatch.setattr("services.stale_repo_service._stored_repos_by_name", lambda: {})
    monkeypatch.setattr("services.stale_repo_service.load_archive_decisions", lambda: {})
    too_long = "acme/" + ("n" * 250)

    messages = slack_archive_messages_for_org("acme", 30, [_stale(too_long), _stale("acme/ok")])

    blocks, repo_names = messages[0]
    assert repo_names == [too_long, "acme/ok"]
    skipped = next(b for b in blocks if too_long in b.get("text", {}).get("text", ""))
    assert "accessory" not in skipped
    assert "block_id" not in skipped
    kept = next(b for b in blocks if "acme/ok" in b.get("text", {}).get("text", ""))
    assert kept["accessory"]["options"][0]["value"] == "archive"


def test_a_rejected_alert_part_does_not_drop_the_rest(monkeypatch):
    monkeypatch.setattr("services.stale_repo_service._stored_repos_by_name", lambda: {})
    monkeypatch.setattr("services.stale_repo_service.load_archive_decisions", lambda: {})
    monkeypatch.setattr(
        "services.org_scan_slack_digest.org_scan_parent_thread",
        lambda settings, org: (None, None),
    )
    monkeypatch.setattr(
        "services.org_scan_slack_digest.slack_org_scan_channel_for_org",
        lambda settings, org: "#dependonme-scans",
    )

    class Notify:
        def __init__(self):
            self.calls = []

        def _resolve_slack_bot_token(self):
            return "xoxb-test", None

        async def send_message_to_slack_channel_blocks(
            self, token, channel, text, blocks, thread_ts=None
        ):
            self.calls.append(thread_ts)
            if len(self.calls) == 1:
                return False, "invalid_blocks", None, None
            return True, "", f"9.{len(self.calls)}", "CSCAN"

    notify = Notify()
    service = StaleRepoService(SimpleNamespace(slack_app_token="xapp-test"), None, notify)
    asyncio.run(
        service._post_slack_alerts(
            30,
            [
                {"org": "acme", "repos": [_stale("acme/old")]},
                {"org": "beta", "repos": [_stale("beta/old")]},
            ],
        )
    )

    assert len(notify.calls) == 2


def _issue_payload():
    return {
        "repository_id": "r1",
        "full_name": "acme/old",
        "last_scan_at": None,
        "counts": {"critical": 1, "high": 0, "medium": 0, "low": 0},
        "bucket": "needs_action",
        "entry": {},
    }


def _stub_issue_blocks(monkeypatch, digest):
    monkeypatch.setattr(digest.org_scan_progress_store, "get", lambda: {})
    monkeypatch.setattr(
        digest,
        "_org_scan_repo_dm_blocks",
        lambda *args, **kwargs: [
            {"type": "section", "text": {"type": "mrkdwn", "text": "ISSUE acme/old"}}
        ],
    )

    async def no_sleep(_seconds):
        return None

    monkeypatch.setattr(asyncio, "sleep", no_sleep)


class _FlushNotify:
    def __init__(self):
        self.dms = []

    async def send_bot_dm_blocks_to_slack_user_id(self, token, slack_user_id, text, blocks):
        self.dms.append((slack_user_id, text, blocks))
        return True, ""


def test_scan_dm_puts_the_archive_question_after_the_issue_messages(monkeypatch):
    import services.org_scan_slack_digest as digest

    monkeypatch.setattr(
        "services.stale_repo_service._stored_repos_by_name",
        lambda: {
            "acme/quiet": {"full_name": "acme/quiet", "maintainer_display_logins": ["Ada"]},
            "acme/kept": {"full_name": "acme/kept", "maintainer_display_logins": ["Ada"]},
        },
    )
    monkeypatch.setattr(
        "services.stale_repo_service.load_archive_decisions",
        lambda: {"acme/kept": {"decision": "keep", "decided_by_github_login": "Ada"}},
    )
    monkeypatch.setattr(
        "services.maintainer_slack_mentions.slack_maintainer_slack_user_ids_for_repo",
        _maintainer_ids,
    )
    monkeypatch.setattr(
        "services.maintainer_slack_mentions.slack_maintainer_mentions_for_repo",
        lambda repo: "<@UADA>",
    )
    monkeypatch.setattr(
        "services.stale_repo_service.stale_repos_store.get",
        lambda: {
            "inactive_days": 30,
            "orgs": [{"org": "acme", "repos": [_stale("acme/quiet"), _stale("acme/kept")]}],
        },
    )
    _stub_issue_blocks(monkeypatch, digest)
    monkeypatch.setattr(
        digest,
        "_pending_dm_repo_payloads",
        lambda settings, slack_user_id, repository_ids, repos_by_id: [_issue_payload()],
    )

    notify = _FlushNotify()
    by_org = {"acme": {"pending_dm_recipients": {"UADA": ["r1"]}, "repos": {"r1": {}}}}
    asyncio.run(
        digest.flush_consolidated_org_scan_dms(
            notify,
            SimpleNamespace(slack_app_token="xapp-test"),
            "xoxb-test",
            by_org,
        )
    )

    assert [user for user, _text, _blocks in notify.dms] == ["UADA", "UADA", "UADA"]
    greeting = notify.dms[0][2][0]["text"]["text"]
    assert "open issues in *1 repository*" in greeting
    assert "*1 more* has had no push for over *30* days" in greeting
    assert "Please confirm below whether each can be archived." in greeting
    assert "ISSUE acme/old" in notify.dms[1][2][0]["text"]["text"]
    assert all("accessory" not in block for block in notify.dms[1][2])
    stale_blocks = notify.dms[2][2]
    menus = [block for block in stale_blocks if block.get("accessory")]
    assert [block["block_id"] for block in menus] == ["stale_archive:acme/quiet"]
    assert menus[0]["accessory"]["action_id"] == STALE_ARCHIVE_SELECT_ACTION_ID
    stale_text = " ".join(
        block.get("text", {}).get("text", "")
        for block in stale_blocks
        if isinstance(block.get("text"), dict)
    )
    assert "acme/quiet" in stale_text
    assert "acme/kept" not in stale_text
    assert by_org["acme"]["dmed_slack_ids"] == ["UADA"]


def test_stale_only_maintainer_gets_the_stale_greeting(monkeypatch):
    import services.org_scan_slack_digest as digest

    monkeypatch.setattr(
        "services.stale_repo_service._stored_repos_by_name",
        lambda: {"acme/quiet": {"full_name": "acme/quiet", "maintainer_display_logins": ["Bee"]}},
    )
    monkeypatch.setattr("services.stale_repo_service.load_archive_decisions", lambda: {})
    monkeypatch.setattr(
        "services.maintainer_slack_mentions.slack_maintainer_slack_user_ids_for_repo",
        _maintainer_ids,
    )
    monkeypatch.setattr(
        "services.maintainer_slack_mentions.slack_maintainer_mentions_for_repo",
        lambda repo: "<@UBEE>",
    )
    monkeypatch.setattr(
        "services.stale_repo_service.stale_repos_store.get",
        lambda: {
            "inactive_days": 30,
            "orgs": [{"org": "acme", "repos": [_stale("acme/quiet")]}],
        },
    )
    _stub_issue_blocks(monkeypatch, digest)

    notify = _FlushNotify()
    by_org = {"acme": {"pending_dm_recipients": {}, "repos": {}}}
    asyncio.run(
        digest.flush_consolidated_org_scan_dms(
            notify,
            SimpleNamespace(slack_app_token="xapp-test"),
            "xoxb-test",
            by_org,
        )
    )

    assert notify.dms[0][0] == "UBEE"
    assert notify.dms[0][1] == (
        "Hi <@UBEE> — *1* repository you maintain has had no push for more than *30* days. "
        "Please confirm below whether each can be archived."
    )
    assert "open issues" not in notify.dms[0][1]
    menus = [block for _user, _text, blocks in notify.dms for block in blocks if block.get("accessory")]
    assert [block["block_id"] for block in menus] == ["stale_archive:acme/quiet"]
    assert by_org["acme"]["dmed_slack_ids"] == ["UBEE"]
    assert digest._summary_dm_recipient_count(by_org["acme"]) == 1


def test_scan_dm_has_no_archive_menu_without_the_slack_app_token(monkeypatch):
    import services.org_scan_slack_digest as digest

    monkeypatch.setattr(
        "services.stale_repo_service._stored_repos_by_name",
        lambda: {"acme/quiet": {"full_name": "acme/quiet", "maintainer_display_logins": ["Bee"]}},
    )
    monkeypatch.setattr("services.stale_repo_service.load_archive_decisions", lambda: {})
    monkeypatch.setattr(
        "services.maintainer_slack_mentions.slack_maintainer_slack_user_ids_for_repo",
        _maintainer_ids,
    )
    monkeypatch.setattr(
        "services.maintainer_slack_mentions.slack_maintainer_mentions_for_repo",
        lambda repo: "<@UBEE>",
    )
    monkeypatch.setattr(
        "services.stale_repo_service.stale_repos_store.get",
        lambda: {
            "inactive_days": 30,
            "orgs": [{"org": "acme", "repos": [_stale("acme/quiet")]}],
        },
    )
    _stub_issue_blocks(monkeypatch, digest)

    notify = _FlushNotify()
    asyncio.run(
        digest.flush_consolidated_org_scan_dms(
            notify,
            SimpleNamespace(slack_app_token=""),
            "xoxb-test",
            {"acme": {"pending_dm_recipients": {}, "repos": {}}},
        )
    )

    assert notify.dms
    assert all(
        "accessory" not in block
        for _user, _text, blocks in notify.dms
        for block in blocks
    )
    assert "Slack app is connected" in " ".join(text for _user, text, _blocks in notify.dms)


def test_no_saved_day_count_adds_no_stale_rows(monkeypatch):
    import services.org_scan_slack_digest as digest

    monkeypatch.setattr(
        "services.stale_repo_service.load_report",
        lambda: {"orgs": [{"org": "acme", "repos": [_stale("acme/quiet")]}]},
    )
    assert load_stale_scan_dm_plan(SimpleNamespace(slack_app_token="xapp-test")) == {}

    monkeypatch.setattr(
        "services.stale_repo_service._stored_repos_by_name",
        lambda: {"acme/old": {"full_name": "acme/old", "maintainer_display_logins": ["Ada"]}},
    )
    _stub_issue_blocks(monkeypatch, digest)
    monkeypatch.setattr(
        digest,
        "_pending_dm_repo_payloads",
        lambda settings, slack_user_id, repository_ids, repos_by_id: [_issue_payload()],
    )
    notify = _FlushNotify()
    asyncio.run(
        digest.flush_consolidated_org_scan_dms(
            notify,
            SimpleNamespace(slack_app_token="xapp-test"),
            "xoxb-test",
            {"acme": {"pending_dm_recipients": {"UADA": ["r1"]}, "repos": {"r1": {}}}},
        )
    )
    assert len(notify.dms) == 2
    assert "open issues" in notify.dms[0][1]
    assert "no push" not in notify.dms[0][1]
    assert all("accessory" not in block for _user, _text, blocks in notify.dms for block in blocks)


def test_preview_footer_counts_stale_only_maintainers_before_the_flush(monkeypatch):
    import services.org_scan_slack_digest as digest

    monkeypatch.setattr(
        "services.stale_repo_service.load_stale_scan_dm_plan",
        lambda settings: {
            "UBEE": {"orgs": {"acme"}, "repo_count": 1, "messages": [], "inactive_days": 30},
            "UADA": {"orgs": {"beta"}, "repo_count": 1, "messages": [], "inactive_days": 30},
        },
    )
    grouped = digest._stale_dm_recipient_ids_by_org(SimpleNamespace())
    odoc = {"dmed_slack_ids": [], "pending_dm_recipients": {"UADA": ["r1"]}}
    assert digest._summary_dm_recipient_count(odoc, grouped["acme"]) == 2
    assert digest._summary_dm_recipient_count(odoc, grouped["beta"]) == 1


def test_archive_option_values_still_map_older_sentences():
    assert archive_choice_from_option("archive") == "archive"
    assert archive_choice_from_option("keep") == "keep"
    assert archive_choice_from_option(
        "Confirm that acme/old can be archived. Record my archive decision for this stale repository."
    ) == "archive"
    assert archive_choice_from_option("Keep acme/old active. Record my decision not to archive this stale repository.") == "keep"
    assert archive_choice_from_option("delete") is None
    assert repo_from_archive_block_id("stale_archive:acme/old") == "acme/old"
    assert repo_from_archive_block_id("stale_archive:../etc") is None


def test_archive_status_and_repo_names():
    assert archive_status(None) == "pending"
    assert archive_status({"decision": "keep"}) == "keep"
    assert archive_status({"decision": "archive"}) == "archive"
    assert archive_status({"decision": "archive", "archived_at": "x"}) == "archive"
    assert valid_repo_full_name("acme/repo.js") == "acme/repo.js"
    assert valid_repo_full_name("../etc/passwd") is None
    assert valid_repo_full_name("../etc") is None
    assert valid_repo_full_name("acme/repo; rm -rf") is None


def test_org_scan_parent_thread_reads_the_posted_parent(monkeypatch):
    import services.org_scan_slack_digest as digest

    monkeypatch.setattr(
        digest.org_scan_slack_digest_store,
        "get",
        lambda: {"by_org": {"acme": {"channel": "C1", "message_ts": "1.2", "repos": {}}}},
    )
    channel, thread_ts = digest.org_scan_parent_thread(
        SimpleNamespace(org_scan_github_orgs=["acme"]),
        "Acme",
    )
    assert channel == "C1"
    assert thread_ts == "1.2"


def _memory_dm_log(monkeypatch):
    saved: dict = {}

    def update(mutator):
        updated = mutator(dict(saved))
        saved.clear()
        saved.update(updated)
        return dict(saved)

    monkeypatch.setattr("services.stale_repo_service.stale_repo_dm_log_store.update", update)
    monkeypatch.setattr(
        "services.stale_repo_service.stale_repo_dm_log_store.get",
        lambda: dict(saved),
    )

    def find_one(**filters):
        slack_user_id = filters.get("slack_user_id")
        people = {
            "UADA": ("Ada", "Ada Lovelace"),
            "UBEE": ("Bee", "Bee"),
        }
        person = people.get(slack_user_id)
        if not person:
            return None
        return {"github_login": person[0], "slack_display_name": person[1], "slack_user_id": slack_user_id}

    monkeypatch.setattr(
        "services.stale_repo_service.maintainer_slack_mappings_store.find_one",
        find_one,
    )
    return saved


def _dm_rows(saved: dict):
    return list(saved.values())


def test_dm_log_keeps_the_newest_fifty_per_repository(monkeypatch):
    saved = _memory_dm_log(monkeypatch)
    events = [
        {
            "full_name": "acme/old",
            "kind": "stale_archive",
            "slack_user_id": "UADA",
            "status": "success",
            "sent_at": f"2026-10-01T00:{index:02d}:00",
        }
        for index in range(DM_LOG_PER_REPO_CAP + 5)
    ]
    events.append(
        {
            "full_name": "acme/other",
            "kind": "stale_archive",
            "slack_user_id": "UBEE",
            "status": "success",
            "sent_at": "2026-10-02T01:00:00",
        }
    )
    append_dm_log(events[:40])
    append_dm_log(events[40:])

    old = [row for row in _dm_rows(saved) if row["full_name"] == "acme/old"]
    other = [row for row in _dm_rows(saved) if row["full_name"] == "acme/other"]
    assert len(old) == DM_LOG_PER_REPO_CAP
    assert min(row["sent_at"] for row in old) == "2026-10-01T00:05:00"
    assert old[0]["github_login"] == "Ada"
    assert len(other) == 1
    assert other[0]["github_login"] == "Bee"


def test_report_view_joins_dm_history_without_storing_it(monkeypatch):
    saved = _memory_dm_log(monkeypatch)
    append_dm_log(
        [
            {
                "full_name": "acme/old",
                "kind": "stale_archive",
                "slack_user_id": "UADA",
                "status": "success",
                "sent_at": "2026-10-02T00:00:00",
                "run_id": "run-1",
            },
            {
                "full_name": "acme/old",
                "kind": "stale_archive",
                "slack_user_id": "UADA",
                "status": "failure",
                "sent_at": "2026-10-03T00:00:00",
            },
        ]
    )
    monkeypatch.setattr("services.stale_repo_service.load_archive_decisions", lambda: {})
    monkeypatch.setattr(
        "services.stale_repo_service.stale_repos_store.set",
        lambda doc: (_ for _ in ()).throw(AssertionError("report_view wrote the stale report")),
    )
    stored = {
        "inactive_days": 30,
        "orgs": [{"org": "acme", "repos": [{"full_name": "acme/old"}]}],
    }

    view = report_view(stored)

    history = view["orgs"][0]["repos"][0]["dm_history"]
    assert [event["sent_at"] for event in history] == ["2026-10-03T00:00:00", "2026-10-02T00:00:00"]
    assert history[1]["github_login"] == "Ada"
    assert history[1]["status"] == "success"
    assert history[1]["run_id"] == "run-1"
    assert "dm_history" not in stored["orgs"][0]["repos"][0]
    assert saved


def test_scan_plan_names_the_repositories_in_each_dm_chunk(monkeypatch):
    monkeypatch.setattr(
        "services.stale_repo_service._stored_repos_by_name",
        lambda: {
            "acme/quiet": {"full_name": "acme/quiet", "maintainer_display_logins": ["Ada"]},
            "acme/kept": {"full_name": "acme/kept", "maintainer_display_logins": ["Ada"]},
        },
    )
    monkeypatch.setattr(
        "services.stale_repo_service.load_archive_decisions",
        lambda: {"acme/kept": {"decision": "keep", "decided_by_github_login": "Ada"}},
    )
    monkeypatch.setattr(
        "services.maintainer_slack_mentions.slack_maintainer_slack_user_ids_for_repo",
        _maintainer_ids,
    )
    monkeypatch.setattr(
        "services.maintainer_slack_mentions.slack_maintainer_mentions_for_repo",
        lambda repo: "<@UADA>",
    )
    plan = plan_stale_scan_dms(
        SimpleNamespace(slack_app_token="xapp-test"),
        [{"org": "acme", "repos": [_stale("acme/quiet"), _stale("acme/kept")]}],
        inactive_days=30,
    )
    _text, _blocks, names = plan["UADA"]["messages"][0]
    assert names == ["acme/quiet"]
    assert "full_names" not in plan["UADA"]
    assert "message_full_names" not in plan["UADA"]


def test_scan_dm_log_records_each_sent_repository(monkeypatch):
    import services.org_scan_slack_digest as digest

    saved = _memory_dm_log(monkeypatch)
    monkeypatch.setattr(
        "services.stale_repo_service._stored_repos_by_name",
        lambda: {"acme/quiet": {"full_name": "acme/quiet", "maintainer_display_logins": ["Ada"]}},
    )
    monkeypatch.setattr("services.stale_repo_service.load_archive_decisions", lambda: {})
    monkeypatch.setattr(
        "services.maintainer_slack_mentions.slack_maintainer_slack_user_ids_for_repo",
        _maintainer_ids,
    )
    monkeypatch.setattr(
        "services.maintainer_slack_mentions.slack_maintainer_mentions_for_repo",
        lambda repo: "<@UADA>",
    )
    monkeypatch.setattr(
        "services.stale_repo_service.stale_repos_store.get",
        lambda: {"inactive_days": 30, "orgs": [{"org": "acme", "repos": [_stale("acme/quiet")]}]},
    )
    _stub_issue_blocks(monkeypatch, digest)
    monkeypatch.setattr(
        digest,
        "_pending_dm_repo_payloads",
        lambda settings, slack_user_id, repository_ids, repos_by_id: [_issue_payload()],
    )
    monkeypatch.setattr(digest.org_scan_progress_store, "get", lambda: {"scan_batch_run_id": "run-9"})

    append_calls = []

    def counting_append(events):
        append_calls.append(len(events))
        return append_dm_log(events)

    monkeypatch.setattr("services.stale_repo_service.append_dm_log", counting_append)
    notify = _FlushNotify()
    asyncio.run(
        digest.flush_consolidated_org_scan_dms(
            notify,
            SimpleNamespace(slack_app_token="xapp-test"),
            "xoxb-test",
            {"acme": {"pending_dm_recipients": {"UADA": ["r1"]}, "repos": {"r1": {}}}},
        )
    )

    logged = {(row["full_name"], row["kind"], row["status"], row["slack_user_id"]) for row in _dm_rows(saved)}
    assert logged == {("acme/quiet", "stale_archive", "success", "UADA")}
    assert {row["run_id"] for row in _dm_rows(saved)} == {"run-9"}
    assert {row["github_login"] for row in _dm_rows(saved)} == {"Ada"}
    assert append_calls == [1]


def test_scan_dm_log_records_a_failed_part_and_still_reaches_the_next_maintainer(monkeypatch):
    import services.org_scan_slack_digest as digest

    saved = _memory_dm_log(monkeypatch)
    monkeypatch.setattr(
        "services.stale_repo_service._stored_repos_by_name",
        lambda: {
            "acme/old": {"full_name": "acme/old", "maintainer_display_logins": ["Ada"]},
            "acme/quiet": {"full_name": "acme/quiet", "maintainer_display_logins": ["Ada", "Bee"]},
        },
    )
    monkeypatch.setattr("services.stale_repo_service.load_archive_decisions", lambda: {})
    monkeypatch.setattr(
        "services.maintainer_slack_mentions.slack_maintainer_slack_user_ids_for_repo",
        _maintainer_ids,
    )
    monkeypatch.setattr(
        "services.maintainer_slack_mentions.slack_maintainer_mentions_for_repo",
        lambda repo: "",
    )
    monkeypatch.setattr(
        "services.stale_repo_service.stale_repos_store.get",
        lambda: {
            "inactive_days": 30,
            "orgs": [{"org": "acme", "repos": [_stale("acme/old"), _stale("acme/quiet")]}],
        },
    )
    _stub_issue_blocks(monkeypatch, digest)

    def payloads(settings, slack_user_id, repository_ids, repos_by_id):
        if slack_user_id == "UADA":
            return [_issue_payload()]
        return []

    monkeypatch.setattr(digest, "_pending_dm_repo_payloads", payloads)

    class Notify(_FlushNotify):
        async def send_bot_dm_blocks_to_slack_user_id(self, token, slack_user_id, text, blocks):
            self.dms.append((slack_user_id, text, blocks))
            body = " ".join(
                block.get("text", {}).get("text", "")
                for block in blocks
                if isinstance(block.get("text"), dict)
            )
            if slack_user_id == "UADA" and "acme/quiet" in body:
                return False, "slack down"
            return True, ""

    append_calls = []

    def counting_append(events):
        append_calls.append(len(events))
        return append_dm_log(events)

    monkeypatch.setattr("services.stale_repo_service.append_dm_log", counting_append)
    notify = Notify()
    asyncio.run(
        digest.flush_consolidated_org_scan_dms(
            notify,
            SimpleNamespace(slack_app_token="xapp-test"),
            "xoxb-test",
            {"acme": {"pending_dm_recipients": {"UADA": ["r1"]}, "repos": {"r1": {}}}},
        )
    )

    recipients = [user for user, _text, _blocks in notify.dms]
    assert "UBEE" in recipients
    logged = {(row["full_name"], row["kind"], row["status"], row["slack_user_id"]) for row in _dm_rows(saved)}
    assert logged == {
        ("acme/old", "stale_archive", "failure", "UADA"),
        ("acme/quiet", "stale_archive", "failure", "UADA"),
        ("acme/quiet", "stale_archive", "success", "UBEE"),
    }
    assert append_calls == [2, 1]
