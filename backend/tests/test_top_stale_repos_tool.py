"""The Slack agent queries the stale report with its own filters and records archive answers."""

import asyncio
from types import SimpleNamespace

import services.slack_agent as agent


def _report():
    return {
        "inactive_days": 60,
        "generated_at": "2026-10-15T00:00:00+00:00",
        "orgs": [
            {
                "org": "acme",
                "repos": [
                    {
                        "full_name": "acme/newer",
                        "days_inactive": 70,
                        "last_push_at": "2026-01-01T00:00:00Z",
                        "visibility": "public",
                        "open_security_issues": 200,
                        "open_dependabot": 200,
                    },
                    {
                        "full_name": "acme/oldest",
                        "days_inactive": 400,
                        "last_push_at": "2024-01-01T00:00:00Z",
                        "visibility": "private",
                        "open_security_issues": 1,
                        "open_code_scanning": 1,
                    },
                ],
            }
        ],
    }


def _big_report():
    """The oldest repositories have no issues; younger stale ones do."""
    return {
        "inactive_days": 60,
        "generated_at": "2026-10-16T00:00:00+00:00",
        "orgs": [
            {
                "org": "acme",
                "repos": [
                    {"full_name": "acme/ancient", "days_inactive": 900, "open_security_issues": 0},
                    {"full_name": "acme/perl-lib", "days_inactive": 800, "open_security_issues": 0},
                    {
                        "full_name": "acme/stale-api",
                        "days_inactive": 200,
                        "open_security_issues": 12,
                        "open_dependabot": 10,
                        "open_secret_scanning": 2,
                    },
                    {
                        "full_name": "acme/stale-web",
                        "days_inactive": 150,
                        "open_security_issues": 4,
                        "open_dependabot": 4,
                    },
                    {"full_name": "acme/younger", "days_inactive": 80, "open_security_issues": 3},
                ],
            },
            {
                "org": "beta",
                "repos": [
                    {
                        "full_name": "beta/stale-tool",
                        "days_inactive": 300,
                        "open_security_issues": 7,
                        "open_code_scanning": 7,
                    },
                ],
            },
        ],
    }


def _patch_sources(monkeypatch, report, decisions=None, stored=None):
    monkeypatch.setattr("services.stale_repo_service.load_report", lambda: report)
    monkeypatch.setattr(
        "services.stale_repo_service.load_archive_decisions",
        lambda: dict(decisions or {}),
    )
    rows = stored if stored is not None else [
        {"full_name": "acme/oldest", "maintainer_display_logins": ["Ada"]},
        {"full_name": "acme/newer", "maintainer_display_logins": []},
        {"full_name": "acme/stale-api", "maintainer_display_logins": ["Ada", "ghost"]},
    ]
    monkeypatch.setattr("models.json_store.repositories_store.get_all", lambda: rows)

    def contacts(repo):
        people = []
        for login in repo.get("maintainer_display_logins") or []:
            if login == "Ada":
                people.append(
                    {"github_login": "Ada", "slack_name": "Ada Chen", "slack_user_id": "UADA", "mapped": True}
                )
            else:
                people.append(
                    {"github_login": login, "slack_name": None, "slack_user_id": None, "mapped": False}
                )
        return people

    monkeypatch.setattr(
        "services.maintainer_slack_mentions.slack_maintainer_contacts_for_repo",
        contacts,
    )


def _as_admin(monkeypatch):
    monkeypatch.setattr(agent, "_require_admin", lambda _slack_user_id: (None, "ada", {}))


def _as_member(monkeypatch):
    monkeypatch.setattr(
        agent,
        "_require_admin",
        lambda _slack_user_id: ({"error": "Admin access required."}, "bee", {}),
    )


def _names(result):
    return [row["repository"] for row in result["repositories"]]


def test_default_query_is_most_inactive_first_with_contributors(monkeypatch):
    _patch_sources(monkeypatch, _report())
    _as_admin(monkeypatch)

    result = agent._tool_get_top_stale_repos(_slack_user_id="U1")

    assert _names(result) == ["acme/oldest", "acme/newer"]
    assert result["repositories"][0]["contributors"][0]["display"] == "<@UADA>"
    assert result["repositories"][1]["contributors"] == []
    assert result["summary"]["matched"] == 2
    assert result["summary"]["with_open_issues"] == 2
    assert result["next_offset"] is None
    assert result["contributors_included"] is True


def test_non_admins_get_repositories_without_contributors(monkeypatch):
    _patch_sources(monkeypatch, _report())
    _as_member(monkeypatch)

    result = agent._tool_get_top_stale_repos(_slack_user_id="U2")

    assert result["contributors_included"] is False
    assert "contributors" not in result["repositories"][0]


def test_no_saved_window_is_an_error_not_a_list(monkeypatch):
    monkeypatch.setattr("services.stale_repo_service.load_report", lambda: {})

    result = agent._tool_get_top_stale_repos(_slack_user_id="U1")

    assert "stale window" in result["error"]
    assert "repositories" not in result


def test_summary_counts_every_match_not_just_the_page(monkeypatch):
    _patch_sources(monkeypatch, _big_report())
    _as_admin(monkeypatch)

    page = agent._tool_get_top_stale_repos(_slack_user_id="U1", limit=2)

    assert _names(page) == ["acme/ancient", "acme/perl-lib"]
    assert all(row["open_issues"] == 0 for row in page["repositories"])
    assert page["summary"]["matched"] == 6
    assert page["summary"]["with_open_issues"] == 4
    assert page["summary"]["open_issues_total"] == 26
    assert page["summary"]["by_org"] == {"acme": 5, "beta": 1}
    assert page["next_offset"] == 2

    following = agent._tool_get_top_stale_repos(_slack_user_id="U1", limit=2, offset=page["next_offset"])
    assert _names(following) == ["beta/stale-tool", "acme/stale-api"]


def test_filters_combine_for_stale_repos_with_issues(monkeypatch):
    _patch_sources(monkeypatch, _big_report())
    _as_admin(monkeypatch)

    result = agent._tool_get_top_stale_repos(
        _slack_user_id="U1",
        min_days="100",
        min_open_issues=1,
        sort_by="open_issues",
    )

    assert _names(result) == ["acme/stale-api", "beta/stale-tool", "acme/stale-web"]
    assert result["filters"] == {"min_days": 100, "min_open_issues": 1}
    assert result["sort"] == {"by": "open_issues", "order": "desc"}
    assert result["summary"]["matched"] == 3


def test_issue_types_scope_the_count_and_the_sort(monkeypatch):
    _patch_sources(monkeypatch, _big_report())
    _as_admin(monkeypatch)

    result = agent._tool_get_top_stale_repos(
        _slack_user_id="U1",
        issue_types=["dependabot"],
        min_open_issues=1,
        sort_by="open_issues",
    )

    assert _names(result) == ["acme/stale-api", "acme/stale-web"]
    assert result["repositories"][0]["open_issues"] == 10
    assert result["summary"]["open_issues_total"] == 14


def test_org_name_day_range_and_visibility_filters(monkeypatch):
    _patch_sources(monkeypatch, _big_report())
    _as_admin(monkeypatch)

    assert _names(agent._tool_get_top_stale_repos(_slack_user_id="U1", org="beta")) == ["beta/stale-tool"]
    assert _names(
        agent._tool_get_top_stale_repos(_slack_user_id="U1", name_contains="STALE-", max_days=200)
    ) == ["acme/stale-api", "acme/stale-web"]
    assert _names(
        agent._tool_get_top_stale_repos(_slack_user_id="U1", max_open_issues=0, sort_by="name")
    ) == ["acme/ancient", "acme/perl-lib"]

    _patch_sources(monkeypatch, _report())
    assert _names(agent._tool_get_top_stale_repos(_slack_user_id="U1", visibility="public")) == ["acme/newer"]


def test_maintainer_filters_are_admin_only_and_match_people(monkeypatch):
    _patch_sources(monkeypatch, _big_report())
    _as_member(monkeypatch)
    denied = agent._tool_get_top_stale_repos(_slack_user_id="U2", maintainers="none")
    assert "admin-only" in denied["error"]

    _as_admin(monkeypatch)
    by_mention = agent._tool_get_top_stale_repos(_slack_user_id="U1", maintainer="<@UADA>")
    assert _names(by_mention) == ["acme/stale-api"]
    by_login = agent._tool_get_top_stale_repos(_slack_user_id="U1", maintainer="@ghost")
    assert _names(by_login) == ["acme/stale-api"]
    unmapped = agent._tool_get_top_stale_repos(_slack_user_id="U1", maintainers="unmapped")
    assert _names(unmapped) == ["acme/stale-api"]
    nobody = agent._tool_get_top_stale_repos(_slack_user_id="U1", maintainers="none")
    assert "acme/stale-api" not in _names(nobody)
    assert nobody["summary"]["matched"] == 5


def test_archive_status_filter_and_row_field(monkeypatch):
    decisions = {
        "acme/ancient": {"full_name": "acme/ancient", "decision": "archive", "decided_by_github_login": "Ada"},
        "acme/perl-lib": {"full_name": "acme/perl-lib", "decision": "keep", "decided_by_github_login": "Bee"},
    }
    _patch_sources(monkeypatch, _big_report(), decisions=decisions)
    _as_admin(monkeypatch)

    confirmed = agent._tool_get_top_stale_repos(_slack_user_id="U1", archive_status="archive")
    assert _names(confirmed) == ["acme/ancient"]
    assert confirmed["repositories"][0]["archive_status"] == "archive"
    assert confirmed["repositories"][0]["archive_decided_by"] == "Ada"

    everything = agent._tool_get_top_stale_repos(_slack_user_id="U1")
    assert everything["summary"]["archive_status"] == {"archive": 1, "keep": 1, "pending": 4}


def _resolve(monkeypatch, login, role):
    # The row a real lookup returns is linked to the requester's own Slack id.
    monkeypatch.setattr(
        agent, "_resolve_requester",
        lambda _slack_user_id: (login, {"github_username": login, "slack_user_id": _slack_user_id}),
    )
    monkeypatch.setattr("deps.get_user_role", lambda _user: role)


def test_maintainer_can_answer_the_archive_question(monkeypatch):
    _patch_sources(monkeypatch, _big_report())
    _resolve(monkeypatch, "Ada", "user")
    saved = []
    monkeypatch.setattr(
        "services.stale_repo_service.stale_repo_archive_store.patch",
        lambda updates: saved.append(updates) or updates,
    )

    result = agent._tool_record_stale_archive_decision("acme/stale-api", "archive", _slack_user_id="UADA")

    assert result["ok"] is True
    assert "Nothing was archived on GitHub" in result["note"]
    assert "main channel" in result["note"]
    assert "<@U" not in result["note"]
    record = saved[0]["acme/stale-api"]
    assert record["decision"] == "archive"
    assert record["decided_by_github_login"] == "Ada"
    assert record["decided_by_slack_user_id"] == "UADA"


def test_old_repo_owner_cannot_answer_without_a_stored_maintainer(monkeypatch):
    report = _big_report()
    report["orgs"][0]["repos"][0]["historical_owner_logins"] = ["OldOwner"]
    _patch_sources(monkeypatch, report, stored=[])
    _resolve(monkeypatch, "OldOwner", "user")
    monkeypatch.setattr(
        "services.stale_repo_service.stale_repo_archive_store.patch",
        lambda updates: (_ for _ in ()).throw(AssertionError("must not write")),
    )

    denied = agent._tool_record_stale_archive_decision("acme/ancient", "archive", _slack_user_id="UOLD")

    assert "Only maintainers" in denied["error"]


def test_non_maintainers_cannot_answer_and_non_stale_repos_have_no_question(monkeypatch):
    _patch_sources(monkeypatch, _big_report())
    _resolve(monkeypatch, "mallory", "user")
    monkeypatch.setattr(
        "services.stale_repo_service.stale_repo_archive_store.patch",
        lambda updates: (_ for _ in ()).throw(AssertionError("must not write")),
    )

    denied = agent._tool_record_stale_archive_decision("acme/stale-api", "archive", _slack_user_id="UM")
    assert "Only maintainers" in denied["error"]

    _resolve(monkeypatch, "Ada", "admin")
    missing = agent._tool_record_stale_archive_decision("acme/active-repo", "archive", _slack_user_id="UADA")
    assert "not in the stale-repository report" in missing["error"]
    bad_name = agent._tool_record_stale_archive_decision("../etc", "archive", _slack_user_id="UADA")
    assert "not a repository name" in bad_name["error"]
    bad_choice = agent._tool_record_stale_archive_decision("acme/stale-api", "delete", _slack_user_id="UADA")
    assert "archive" in bad_choice["error"]


def test_admin_answer_offers_the_archive_step(monkeypatch):
    _patch_sources(monkeypatch, _big_report(), stored=[])
    _resolve(monkeypatch, "boss", "admin")
    monkeypatch.setattr(
        "services.stale_repo_service.stale_repo_archive_store.patch",
        lambda updates: updates,
    )

    result = agent._tool_record_stale_archive_decision("acme/ancient", "archive", _slack_user_id="UBOSS")

    assert result["ok"] is True
    assert "main channel" in result["note"]
    assert "<@U" not in result["note"]
    assert "archive_stale_repository" not in result["note"]
    assert "do not call any archive tool" in result["note"].lower()


def test_stale_tools_are_registered_and_kept_apart_from_the_issue_overview():
    names = [tool["function"]["name"] for tool in agent.TOOL_DEFINITIONS]
    for name in ("get_top_stale_repos", "record_stale_archive_decision"):
        assert name in names
    assert "archive_stale_repository" not in names
    assert agent.TOOL_IMPLEMENTATIONS["get_top_stale_repos"] is agent._tool_get_top_stale_repos
    assert agent.TOOL_IMPLEMENTATIONS["record_stale_archive_decision"] is agent._tool_record_stale_archive_decision
    assert "archive_stale_repository" not in agent.ASYNC_TOOLS
    assert "record_stale_archive_decision" in agent.PERSONAL_TOOLS
    overview = next(t for t in agent.TOOL_DEFINITIONS if t["function"]["name"] == "get_security_overview")
    assert "get_top_stale_repos" in overview["function"]["description"]
    stale = next(t for t in agent.TOOL_DEFINITIONS if t["function"]["name"] == "get_top_stale_repos")
    props = stale["function"]["parameters"]["properties"]
    for key in ("min_days", "max_days", "min_open_issues", "issue_types", "maintainer", "archive_status", "sort_by", "offset"):
        assert key in props
    assert "with_issues" not in props
    assert "Never answer a stale-repo question with get_security_overview" in agent.SYSTEM_PROMPT
    assert "<@U0" not in agent.SYSTEM_PROMPT
    assert "stale-repository alert menu" in agent.SYSTEM_PROMPT


class _Slack:
    def __init__(self):
        self.updates = []
        self.posts = []
        self.ephemerals = []

    async def chat_update(self, **kwargs):
        self.updates.append(kwargs)

    async def chat_postMessage(self, **kwargs):
        self.posts.append(kwargs)

    async def chat_postEphemeral(self, **kwargs):
        self.ephemerals.append(kwargs)


ARCHIVE_CONTACT = "UARCHIVER"
TRACKING_CHANNEL = "CTRACKING"


def _click_service(notify_id=ARCHIVE_CONTACT):
    service = agent.SlackAgentService(
        SimpleNamespace(
            llm_api_key="",
            ai_configured=False,
            slack_activity_alerts_channel=TRACKING_CHANNEL,
            stale_archive_notify_slack_user_id=notify_id,
        )
    )
    client = _Slack()
    service._bolt_app = SimpleNamespace(client=client)
    return service, client


def _archive_click(value="archive", user="UADA"):
    block_id = "stale_archive:acme/old"
    return {
        "user": {"id": user},
        "channel": {"id": "CSCAN"},
        "actions": [{
            "action_id": "agent_choice_stale_archive",
            "block_id": block_id,
            "selected_option": {"text": {"type": "plain_text", "text": "Yes, archive it"}, "value": value},
        }],
        "message": {
            "ts": "111.222",
            "blocks": [
                {
                    "type": "section",
                    "block_id": block_id,
                    "text": {"type": "mrkdwn", "text": "• <https://github.com/acme/old|acme/old> — 40 days"},
                    "accessory": {"type": "static_select"},
                },
                {
                    "type": "section",
                    "block_id": "stale_archive:acme/other",
                    "text": {"type": "mrkdwn", "text": "• acme/other"},
                    "accessory": {"type": "static_select"},
                },
            ],
        },
    }


def test_non_maintainer_click_leaves_the_archive_menu(monkeypatch):
    service, client = _click_service()
    monkeypatch.setattr(
        agent,
        "_stale_archive_authority",
        lambda slack_user_id, repo: (
            {"error": "Only maintainers of acme/old can answer."},
            None,
            False,
            None,
        ),
    )
    monkeypatch.setattr(
        agent,
        "record_archive_decision",
        lambda *args, **kwargs: (_ for _ in ()).throw(AssertionError("must not record")),
    )

    asyncio.run(service._handle_agent_choice(_archive_click(user="UM")))

    assert client.updates == []
    assert client.posts == []
    assert client.ephemerals[0]["user"] == "UM"
    assert "Only maintainers" in client.ephemerals[0]["text"]


def test_maintainer_confirmation_drops_only_that_menu_and_tags_the_archive_contact(monkeypatch):
    service, client = _click_service()
    saved = []

    def _save(name, choice, github_login="", slack_user_id=None):
        saved.append((name, choice, github_login, slack_user_id))
        return {
            "decision": choice,
            "decided_by_slack_user_id": slack_user_id,
            "decided_by_github_login": github_login,
        }

    monkeypatch.setattr(
        agent, "_stale_archive_authority", lambda slack_user_id, repo: (None, "Ada", False, "acme/old")
    )
    monkeypatch.setattr(agent, "record_archive_decision", _save)

    asyncio.run(service._handle_stale_archive_choice(_archive_click()))

    assert saved == [("acme/old", "archive", "Ada", "UADA")]
    assert client.ephemerals == []
    answered, other = client.updates[0]["blocks"]
    assert "accessory" not in answered
    assert "Confirmed to archive by <@UADA>" in answered["text"]["text"]
    assert "accessory" in other
    main = next(post for post in client.posts if post["channel"] == TRACKING_CHANNEL)
    assert "thread_ts" not in main
    assert f"<@{ARCHIVE_CONTACT}>" in main["text"]
    assert "stale-repository alert" in main["text"]
    assert "acme/old" in main["text"]
    thread = next(post for post in client.posts if post["channel"] == "CSCAN")
    assert thread["thread_ts"] == "111.222"
    assert ARCHIVE_CONTACT not in thread["text"]
    assert "main channel" in thread["text"]


def test_dm_archive_click_saves_the_answer_and_drops_only_that_menu(monkeypatch):
    service, client = _click_service()
    saved = []

    def _save(name, choice, github_login="", slack_user_id=None):
        saved.append((name, choice, github_login, slack_user_id))
        return {
            "decision": choice,
            "decided_by_slack_user_id": slack_user_id,
            "decided_by_github_login": github_login,
        }

    monkeypatch.setattr(
        agent, "_stale_archive_authority", lambda slack_user_id, repo: (None, "Ada", False, "acme/old")
    )
    monkeypatch.setattr(agent, "record_archive_decision", _save)

    body = _archive_click()
    body["channel"] = {"id": "D0123ABC"}
    asyncio.run(service._handle_stale_archive_choice(body))

    assert saved == [("acme/old", "archive", "Ada", "UADA")]
    assert client.updates[0]["channel"] == "D0123ABC"
    answered, other = client.updates[0]["blocks"]
    assert answered["block_id"] == "stale_archive:acme/old"
    assert "accessory" not in answered
    assert "Confirmed to archive by <@UADA>" in answered["text"]["text"]
    assert other["block_id"] == "stale_archive:acme/other"
    assert "accessory" in other


def test_keep_answer_does_not_tag_the_archive_contact(monkeypatch):
    service, client = _click_service()
    monkeypatch.setattr(
        agent, "_stale_archive_authority", lambda slack_user_id, repo: (None, "Ada", False, "acme/old")
    )
    monkeypatch.setattr(
        agent,
        "record_archive_decision",
        lambda name, choice, github_login="", slack_user_id=None: {
            "decision": choice,
            "decided_by_slack_user_id": slack_user_id,
            "decided_by_github_login": github_login,
        },
    )

    asyncio.run(service._handle_stale_archive_choice(_archive_click(value="keep")))

    answered = client.updates[0]["blocks"][0]
    assert "kept active by <@UADA>" in answered["text"]["text"]
    assert [post["channel"] for post in client.posts] == ["CSCAN"]
    assert ARCHIVE_CONTACT not in client.posts[0]["text"]


def test_an_older_alert_sentence_still_records_archive(monkeypatch):
    service, client = _click_service()
    saved = []
    monkeypatch.setattr(
        agent, "_stale_archive_authority", lambda slack_user_id, repo: (None, "Ada", False, "acme/old")
    )
    monkeypatch.setattr(
        agent,
        "record_archive_decision",
        lambda name, choice, github_login="", slack_user_id=None: saved.append(choice) or {
            "decision": choice,
            "decided_by_slack_user_id": slack_user_id,
        },
    )

    asyncio.run(
        service._handle_stale_archive_choice(
            _archive_click(
                value=(
                    "Confirm that acme/old can be archived. Record my archive decision for "
                    "this stale repository."
                )
            )
        )
    )

    assert saved == ["archive"]
    main = next(post for post in client.posts if post["channel"] == TRACKING_CHANNEL)
    assert f"<@{ARCHIVE_CONTACT}>" in main["text"]
    assert "thread_ts" not in main


def test_confirmation_without_an_archive_contact_tags_nobody(monkeypatch):
    service, client = _click_service(notify_id="")
    monkeypatch.setattr(
        agent, "_stale_archive_authority", lambda slack_user_id, repo: (None, "Ada", False, "acme/old")
    )
    monkeypatch.setattr(
        agent,
        "record_archive_decision",
        lambda name, choice, github_login="", slack_user_id=None: {
            "decision": choice,
            "decided_by_slack_user_id": slack_user_id,
        },
    )

    asyncio.run(service._handle_stale_archive_choice(_archive_click()))

    main = next(post for post in client.posts if post["channel"] == TRACKING_CHANNEL)
    assert main["text"].startswith("<@UADA> confirmed")


def test_system_prompt_is_filled_with_this_deployments_names():
    settings = SimpleNamespace(bot_name="Sentinel", org_display_name="Acme", schedule_timezone="Europe/Berlin")
    prompt = agent.build_system_prompt(settings, today="2026-01-02")
    assert prompt.startswith("You are Sentinel,")
    assert "Acme's GitHub repositories" in prompt
    assert "Scan times are in Europe/Berlin." in prompt
    assert "[Sentinel reacted :emoji:]" in prompt
    assert "2026-01-02" in prompt
    assert "{" not in prompt.replace("{today}", "")
    generic = agent.build_system_prompt(SimpleNamespace(), today="2026-01-02")
    assert "the organization's GitHub repositories" in generic and "You are DependOnMe," in generic
