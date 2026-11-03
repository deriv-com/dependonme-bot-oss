"""Org-scan Slack digest: one parent summary per GitHub org plus one maintainer DM per scan.

The *parent* channel message is edited (``chat.update``) as the scan runs: organization,
scan period, running issue totals and severity breakdown, plus the prioritize paragraph.

Maintainer DMs are **consolidated**: as repos qualify their recipients are queued
(``pending_dm_recipients``), and when the run finishes each person receives one Block Kit
DM listing every repository of theirs that this scan flagged — a maintainer of thirty repos is
messaged once, not thirty times. Unanswered stale repositories (``archive_status`` pending)
that person maintains are appended after those issue messages, and asked again on each scan.
Only a recorded maintainer gets that dropdown; all-time contributors named on the channel list
do not. Someone with only stale repositories still gets a DM. Each repository gets a header, a severity caption and its own
action row: the buttons the Slack agent runs in-thread (**Fix with AI** / **Copy Fix Prompt**, or
**Create PR** / **Regenerate fix** when a fix is already waiting; **Review PR** links to GitHub
when a critical autofix PR exists), plus a *Not a maintainer?* dropdown to leave that repo's
maintainer list or mute its alerts. Clicks are executed as the clicking user, so the agent's maintainer gating applies per
person; without an agent worker the buttons fall back to dashboard deep links, and every action
taken in the DM is mirrored to the tracking channel (``services.slack_activity_alerts``). Very long
lists spill into continuation messages only when Slack's 50-block cap is hit.

When the org scan finishes, the parent channel message is marked *Completed* (issue totals only).
Thread replies under that post list every affected repository as a GitHub link with maintainer
``@`` / ``<@U…>`` mentions; long lists are split across multiple thread replies (Slack mrkdwn size
limit). A footer line states how many developers the summary DM reaches.
"""

from __future__ import annotations

import asyncio
import logging
import re
from urllib.parse import quote
from typing import Any, Dict, List, Optional, Set, Tuple

from models import repositories_store
from models.json_store import (
    org_scan_progress_store,
    org_scan_slack_alerts_store,
    org_scan_slack_digest_store,
    org_scan_slack_terminate_snapshot_store,
)
from services.maintainer_slack_mentions import (
    slack_maintainer_mentions_for_repo,
    slack_maintainer_slack_user_ids_for_repo,
)

logger = logging.getLogger(__name__)

_digest_lock = asyncio.Lock()

# Gap between the messages of one maintainer's scan DM (Slack allows ~1 post/sec per channel).
_DM_MESSAGE_INTERVAL_SEC = 0.4


def slack_org_scan_channel_for_org(settings: Any, github_org: str) -> str:
    """Resolve Slack destination for a GitHub org.

    Order: admin GCS mappings (``org_scan_slack_alerts``), env
    ``SLACK_ORG_SCAN_NOTIFY_CHANNELS``, then ``SLACK_ORG_SCAN_NOTIFY_CHANNEL``.
    """
    key = (github_org or "").strip().lower()
    if key:
        try:
            doc = org_scan_slack_alerts_store.get()
            if isinstance(doc, dict):
                maps = doc.get("mappings")
                if isinstance(maps, dict) and key in maps:
                    v = maps.get(key)
                    if isinstance(v, str) and v.strip():
                        return v.strip()
        except Exception as exc:
            logger.warning("slack_org_scan_channel_for_org: GCS slack alerts read failed: %s", exc)

    m = getattr(settings, "slack_org_scan_notify_channels", None) or {}
    if isinstance(m, dict) and key in m and str(m[key]).strip():
        return str(m[key]).strip()
    return (getattr(settings, "slack_org_scan_notify_channel", None) or "").strip()


def org_scan_parent_thread(settings: Any, github_org: str) -> Tuple[Optional[str], Optional[str]]:
    """Channel and ``thread_ts`` of the org-scan parent, when that alert is already in the channel."""
    key = _norm_org_key(github_org)
    if not key:
        return None, None
    try:
        raw = org_scan_slack_digest_store.get()
    except Exception:
        logger.warning("Could not read the org-scan Slack thread for %s", key, exc_info=True)
        return None, None
    odoc = _digest_get_by_org(raw, settings).get(key)
    if not isinstance(odoc, dict):
        return None, None
    channel = str(odoc.get("channel") or "").strip()
    thread_ts = str(odoc.get("message_ts") or "").strip()
    if not channel or not thread_ts:
        return None, None
    return channel, thread_ts


def _zero_severity_counts() -> Dict[str, int]:
    return {"critical": 0, "high": 0, "medium": 0, "low": 0}


def _empty_org_doc() -> Dict[str, Any]:
    return {
        "repos": {},
        "message_ts": None,
        "channel": None,
        "scan_started_at": None,
        "cumulative_severity": _zero_severity_counts(),
        "cumulative_thread_repo_ids": [],
        "slack_completion_thread_done": False,
        "dmed_slack_ids": [],
        "pending_dm_recipients": {},
    }


def _ensure_odoc_cumulative_fields(odoc: Dict[str, Any]) -> None:
    """Ensure org digest doc can track running totals for thread-replied repos (legacy-safe)."""
    cs = odoc.get("cumulative_severity")
    if not isinstance(cs, dict):
        odoc["cumulative_severity"] = _zero_severity_counts()
    else:
        for k in ("critical", "high", "medium", "low"):
            cs.setdefault(k, 0)
    ids = odoc.get("cumulative_thread_repo_ids")
    if not isinstance(ids, list):
        odoc["cumulative_thread_repo_ids"] = []
    dm_ids = odoc.get("dmed_slack_ids")
    if not isinstance(dm_ids, list):
        odoc["dmed_slack_ids"] = []
    pending = odoc.get("pending_dm_recipients")
    if not isinstance(pending, dict):
        odoc["pending_dm_recipients"] = {}


def _norm_org_key(org: str) -> str:
    return org.strip().lower()


def _github_org_from_repo(repo: Dict[str, Any], repository_id: str) -> Optional[str]:
    fn = (repo.get("full_name") or repository_id or "").strip()
    if "/" not in fn:
        return None
    return _norm_org_key(fn.split("/")[0])


def _display_org_name(settings: Any, org_key: str) -> str:
    for o in getattr(settings, "org_scan_github_orgs", None) or []:
        if _norm_org_key(str(o)) == org_key:
            return str(o).strip()
    return org_key


def _digest_wrap(by_org: Dict[str, Any]) -> Dict[str, Any]:
    return {"by_org": by_org}


async def remove_repository_from_org_scan_slack_digest(
    repository_id: str,
    settings: Any,
) -> None:
    """Remove a repository id from the in-memory Slack digest maps (e.g. repo archived and purged)."""
    rid = (repository_id or "").strip()
    if not rid:
        return
    async with _digest_lock:
        raw = org_scan_slack_digest_store.get()
        by_org = _digest_get_by_org(raw, settings)
        changed = False
        for _ok, odoc in list(by_org.items()):
            if not isinstance(odoc, dict):
                continue
            repos_map = odoc.get("repos")
            if isinstance(repos_map, dict) and rid in repos_map:
                del repos_map[rid]
                changed = True
            ids = odoc.get("cumulative_thread_repo_ids")
            if isinstance(ids, list) and rid in ids:
                odoc["cumulative_thread_repo_ids"] = [x for x in ids if x != rid]
                changed = True
        if changed:
            org_scan_slack_digest_store.set(_digest_wrap(by_org))


def _digest_get_by_org(doc: Any, settings: Any) -> Dict[str, Any]:
    """Normalize store payload to a ``by_org`` map (migrate legacy single-digest shape)."""
    orgs_cfg = [
        _norm_org_key(o)
        for o in (getattr(settings, "org_scan_github_orgs", None) or [])
        if o and str(o).strip()
    ]
    if not isinstance(doc, dict):
        return {o: _empty_org_doc() for o in orgs_cfg}

    if isinstance(doc.get("by_org"), dict):
        by_org: Dict[str, Any] = {}
        for k, v in doc["by_org"].items():
            nk = _norm_org_key(str(k))
            by_org[nk] = dict(v) if isinstance(v, dict) else _empty_org_doc()
        for o in orgs_cfg:
            by_org.setdefault(o, _empty_org_doc())
        return by_org

    legacy_repos = doc.get("repos") or {}
    by_org = {o: _empty_org_doc() for o in orgs_cfg}
    for rid, row in legacy_repos.items():
        if not isinstance(row, dict):
            continue
        ok = _github_org_from_repo(row, str(rid))
        if ok and ok in by_org:
            by_org[ok]["repos"][str(rid)] = row
        elif orgs_cfg:
            by_org[orgs_cfg[0]]["repos"][str(rid)] = row
    ts, ch, sa = doc.get("message_ts"), doc.get("channel"), doc.get("scan_started_at")
    if ts and orgs_cfg:
        prefer = next((o for o in orgs_cfg if by_org[o]["repos"]), orgs_cfg[0])
        by_org[prefer]["message_ts"] = ts
        by_org[prefer]["channel"] = ch
        by_org[prefer]["scan_started_at"] = sa
    return by_org


def _count_open_issues_by_severity(repository_id: str) -> dict[str, int]:
    from routers.repos import _count_open_issues_by_severity as fn

    return fn(repository_id)


def _severity_compact_shortcodes(counts: Dict[str, int]) -> str:
    """Severity summary for digest (render in a *context* block for smaller caption text)."""
    order = (
        ("critical", ":large_purple_circle:", "Critical"),
        ("high", ":red_circle:", "High"),
        ("medium", ":large_yellow_circle:", "Medium"),
        ("low", ":large_green_circle:", "Low"),
    )
    parts: list[str] = []
    for key, emoji, label in order:
        n = int(counts.get(key) or 0)
        if n > 0:
            parts.append(f"{emoji} {label} — {n}")
    return " | ".join(parts) if parts else "No open issues"


def _affected_repo_rows_from_odoc(
    odoc: Dict[str, Any],
) -> List[Tuple[str, Dict[str, Any]]]:
    """(full_name, repo_row) for repos in this digest's completion list, sorted by name."""
    _ensure_odoc_cumulative_fields(odoc)
    ids = odoc.get("cumulative_thread_repo_ids")
    if not isinstance(ids, list):
        return []
    repos_map = odoc.get("repos")
    if not isinstance(repos_map, dict):
        repos_map = {}
    rows_out: List[Tuple[str, Dict[str, Any]]] = []
    seen: Set[str] = set()
    for rid in ids:
        rid_s = str(rid).strip()
        if not rid_s:
            continue
        row = repos_map.get(rid_s)
        rec: Dict[str, Any] = dict(row) if isinstance(row, dict) else {}
        fn = str(rec.get("full_name") or "").strip() or rid_s
        if fn in seen:
            continue
        seen.add(fn)
        rows_out.append((fn, rec))
    rows_out.sort(key=lambda t: t[0].lower())
    return rows_out


def _affected_repo_display_names_from_odoc(odoc: Dict[str, Any]) -> List[str]:
    """Human-readable repo names for repos included in this org-scan digest (non-skip)."""
    return [fn for fn, _ in _affected_repo_rows_from_odoc(odoc)]


_GH_REPO_SEGMENT_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,98}[A-Za-z0-9])?$")


def _slack_bullet_github_repo_link(full_name: str) -> str:
    """One bullet line with Slack mrkdwn link to github.com (avoids code-style backticks)."""
    fn = (full_name or "").strip()
    if not fn:
        return "• _(unknown repository)_"
    parts = fn.split("/")
    if len(parts) != 2:
        return f"• {fn}"
    owner, repo = parts[0].strip(), parts[1].strip()
    if not owner or not repo or "|" in fn or "<" in fn or ">" in fn:
        return f"• {fn}"
    if not (_GH_REPO_SEGMENT_RE.match(owner) and _GH_REPO_SEGMENT_RE.match(repo)):
        return f"• {fn}"
    url = f"https://github.com/{quote(owner, safe='')}/{quote(repo, safe='')}"
    return f"• <{url}|{fn}>"


def _build_one_repo_line_mrkdn(full_name: str, repo: Dict[str, Any]) -> str:
    """One bullet: GitHub repo link plus Slack maintainer mentions when configured."""
    line = _slack_bullet_github_repo_link(full_name)
    mentions = slack_maintainer_mentions_for_repo(repo).strip()
    if mentions:
        return f"{line} — {mentions}"
    return line


def _dm_footer_text(dmed_unique_count: int, repos_non_empty: bool) -> str:
    """Footer for the completion thread — each developer gets ONE summary DM for the whole scan."""
    n = max(0, int(dmed_unique_count))
    if n == 0:
        lines = ["No summary DMs for this scan."]
        if repos_non_empty:
            lines.append(
                "_Slack maintainer mappings may be missing or sends failed._",
            )
        return "\n".join(lines)
    if n == 1:
        return "1 developer gets a single summary DM for this scan."
    return f"{n} developers each get a single summary DM for this scan."


# Slack ``section`` mrkdwn ``text`` max is 3000; stay under for safety.
_SLACK_COMPLETION_THREAD_MRDKWN_MAX = 2900


def _build_org_scan_completion_thread_chunks(
    org_display: str,
    dmed_unique_count: int,
    repo_rows: List[Tuple[str, Dict[str, Any]]],
    *,
    max_chars: int = _SLACK_COMPLETION_THREAD_MRDKWN_MAX,
) -> List[str]:
    """One or more thread reply bodies: every repo listed with maintainer mentions; split by size."""
    cap = max(512, int(max_chars))
    header1 = f"Org scan for *{org_display}* is complete.\n\n*Affected repositories:*\n"
    header_more = "*Affected repositories (continued):*\n"

    repo_lines: List[str] = []
    for fn, repo in repo_rows:
        fn_s = (fn or "").strip()
        if not fn_s:
            continue
        repo_lines.append(_build_one_repo_line_mrkdn(fn_s, repo))

    footer = _dm_footer_text(dmed_unique_count, bool(repo_lines))

    if not repo_lines:
        body = (
            header1.rstrip()
            + "\n\n_No repositories were flagged for maintainer digests in this run._\n\n"
            + footer
        )
        if len(body) > cap:
            body = body[: max(0, cap - 1)] + "…"
        return [body]

    chunks: List[str] = []
    i = 0
    while i < len(repo_lines):
        cur_prefix = header1 if not chunks else header_more
        cur_lines: List[str] = []
        while i < len(repo_lines):
            next_line = repo_lines[i]
            mid = "\n".join(cur_lines + [next_line]) if cur_lines else next_line
            prospective_body = cur_prefix + mid
            will_be_last_after = (i + 1) >= len(repo_lines)
            slack_len = len(prospective_body) + (
                len(footer) + 2 if will_be_last_after else 0
            )
            if slack_len <= cap:
                cur_lines.append(next_line)
                i += 1
            else:
                break
        if not cur_lines:
            line = repo_lines[i]
            room = cap - len(cur_prefix)
            if i >= len(repo_lines) - 1:
                room -= len(footer) + 2
            room = max(24, room)
            truncated = line[: max(0, room - 1)] + "…"
            cur_lines.append(truncated)
            i += 1
        will_last = i >= len(repo_lines)
        text = cur_prefix + "\n".join(cur_lines)
        if will_last:
            text = text.rstrip() + "\n\n" + footer
        if len(text) > cap:
            text = text[: max(0, cap - 1)] + "…"
        chunks.append(text)
    return chunks


async def _post_org_scan_completion_thread_replies(
    notification_service: Any,
    slack_token: str,
    channel: str,
    message_ts: str,
    org_display: str,
    org_key: str,
    dmed_n: int,
    odoc: Dict[str, Any],
) -> bool:
    """Post scan-completion thread message(s). Returns True if every post succeeded."""
    rows = _affected_repo_rows_from_odoc(odoc)
    chunks = _build_org_scan_completion_thread_chunks(org_display, dmed_n, rows)
    ok_all = True
    for idx, body in enumerate(chunks):
        thread_fb = (
            f"Scan complete — {org_display}"
            if idx == 0
            else f"Scan complete (continued) — {org_display}"
        )
        thread_blocks = [
            {"type": "section", "text": {"type": "mrkdwn", "text": body}},
        ]
        logger.info(
            "[OrgScan Slack digest] Completion thread part %s/%s org=%s channel=%s parent_ts=%s",
            idx + 1,
            len(chunks),
            org_key,
            channel,
            message_ts,
        )
        ok_th, err_th, _, _ = await notification_service.send_message_to_slack_channel_blocks(
            slack_token,
            str(channel),
            thread_fb,
            thread_blocks,
            thread_ts=str(message_ts),
        )
        if not ok_th:
            ok_all = False
            logger.warning(
                "Org-scan Slack digest completion thread part %s failed org=%s: %s",
                idx + 1,
                org_key,
                err_th,
            )
    return ok_all


def reset_org_scan_slack_digest(settings: Any) -> None:
    """Clear digest state when a new org-scan run is queued (one slot per configured GitHub org)."""
    orgs_cfg = [
        _norm_org_key(o)
        for o in (getattr(settings, "org_scan_github_orgs", None) or [])
        if o and str(o).strip()
    ]
    by_org = {o: _empty_org_doc() for o in orgs_cfg}
    org_scan_slack_digest_store.set(_digest_wrap(by_org))


def queue_org_scan_slack_digest_parents_for_stale_termination(settings: Any) -> None:
    """Before clearing digest state for a new run, remember Slack parents so the worker can set *Terminated*.

    Avoids leaving a stuck *Scanning* parent (e.g. server died mid-run) when a new scan is queued.
    """
    raw = org_scan_slack_digest_store.get()
    by_org = _digest_get_by_org(raw, settings)
    parents: List[Dict[str, Any]] = []
    for org_key, odoc in by_org.items():
        if not isinstance(odoc, dict):
            continue
        ts, ch = odoc.get("message_ts"), odoc.get("channel")
        if not ts or not ch:
            continue
        _ensure_odoc_cumulative_fields(odoc)
        parents.append(
            {
                "org_key": org_key,
                "message_ts": ts,
                "channel": ch,
                "scan_started_at": odoc.get("scan_started_at"),
                "cumulative_severity": dict(odoc["cumulative_severity"]),
            }
        )
    org_scan_slack_terminate_snapshot_store.set({"parents": parents})
    reset_org_scan_slack_digest(settings)


async def flush_queued_org_scan_slack_parent_terminations(
    notification_service: Any,
    settings: Any,
) -> None:
    """Update queued Slack parents to *Terminated* (:x:). Call at the start of a scan worker."""
    doc = org_scan_slack_terminate_snapshot_store.get()
    parents = (doc or {}).get("parents") if isinstance(doc, dict) else None
    if not isinstance(parents, list) or not parents:
        return
    if not (getattr(settings, "slack_org_scan_notify_channel", None) or "").strip() and not (
        getattr(settings, "slack_org_scan_notify_channels", None) or {}
    ):
        org_scan_slack_terminate_snapshot_store.set({"parents": []})
        return
    slack_token, _ = notification_service._resolve_slack_bot_token()
    if not slack_token:
        logger.warning(
            "Org-scan Slack stale-terminate flush skipped — SLACK_BOT_TOKEN not configured"
        )
        return

    for p in parents:
        if not isinstance(p, dict):
            continue
        org_key = str(p.get("org_key") or "").strip().lower()
        message_ts = p.get("message_ts")
        channel = p.get("channel")
        if not org_key or not message_ts or not channel:
            continue
        org_display = _display_org_name(settings, org_key)
        cs = p.get("cumulative_severity")
        if not isinstance(cs, dict):
            cs = _zero_severity_counts()
        totals = {k: int(cs.get(k) or 0) for k in ("critical", "high", "medium", "low")}
        grand = sum(totals.values())
        scan_started_at = p.get("scan_started_at")
        if not isinstance(scan_started_at, str):
            scan_started_at = None
        parent_text, parent_blocks = _build_parent_text_and_blocks(
            notification_service,
            github_org_display=org_display,
            status="terminated",
            scan_started_at=scan_started_at,
            severity_totals=totals,
            grand_total=grand,
        )
        ok, err = await notification_service.chat_update_channel_message(
            slack_token,
            str(channel),
            str(message_ts),
            parent_text,
            parent_blocks,
        )
        if ok:
            logger.info(
                "[OrgScan Slack digest] Stale parent marked Terminated org=%s ts=%s",
                org_key,
                message_ts,
            )
        else:
            logger.warning(
                "Org-scan Slack stale-terminate update failed org=%s: %s",
                org_key,
                err,
            )

    org_scan_slack_terminate_snapshot_store.set({"parents": []})


def _merge_repo_row(prev: Optional[Dict[str, Any]], incoming: Dict[str, Any]) -> Dict[str, Any]:
    base: Dict[str, Any] = dict(prev) if isinstance(prev, dict) else {}
    for k, v in incoming.items():
        if v is not None:
            base[k] = v
    base["wants_critical_layout"] = bool(
        base.get("wants_critical_layout") or incoming.get("wants_critical_layout")
    )
    base["wants_non_critical_line"] = bool(
        base.get("wants_non_critical_line") or incoming.get("wants_non_critical_line")
    )
    return base


def _repository_ids_for_org_scan_org(github_org_key: str) -> List[str]:
    """All ``org_scan_included`` repository ids whose GitHub owner matches *github_org_key*."""
    key = _norm_org_key(github_org_key)
    out: List[str] = []
    for r in repositories_store.get_all():
        if not r.get("org_scan_included") or not r.get("id"):
            continue
        owner = (r.get("owner") or "").strip().lower()
        if not owner:
            fn = (r.get("full_name") or "").strip()
            if "/" in fn:
                owner = fn.split("/")[0].strip().lower()
        if owner == key:
            out.append(str(r["id"]))
    return out


def _aggregate_totals_for_github_org(github_org_key: str) -> Tuple[Dict[str, int], int]:
    """Sum open issues across every org-scanned repo for this GitHub org (final parent message when scan completes)."""
    totals = _zero_severity_counts()
    for rid in _repository_ids_for_org_scan_org(github_org_key):
        c = _count_open_issues_by_severity(str(rid))
        for k in totals:
            totals[k] += int(c.get(k) or 0)
    grand = sum(totals.values())
    return totals, grand


def _cumulative_totals_from_odoc(odoc: Dict[str, Any]) -> Tuple[Dict[str, int], int]:
    """Running totals from repos that have been added to the parent digest in this run."""
    _ensure_odoc_cumulative_fields(odoc)
    cs = odoc["cumulative_severity"]
    totals = {k: int(cs.get(k) or 0) for k in ("critical", "high", "medium", "low")}
    grand = sum(totals.values())
    return totals, grand


def _apply_thread_reply_to_cumulative(odoc: Dict[str, Any], repository_id: str) -> None:
    """Add this repo's open-issue counts once when it is first included in the parent digest (non-skip)."""
    _ensure_odoc_cumulative_fields(odoc)
    ids: List[str] = odoc["cumulative_thread_repo_ids"]
    if repository_id in ids:
        return
    ids.append(repository_id)
    counts = _count_open_issues_by_severity(repository_id)
    cs: Dict[str, Any] = odoc["cumulative_severity"]
    for k in ("critical", "high", "medium", "low"):
        cs[k] = int(cs.get(k) or 0) + int(counts.get(k) or 0)


def _classify_repo_bucket(
    entry: Dict[str, Any],
    counts: Dict[str, int],
) -> str:
    if (entry.get("failure_error") or "").strip():
        return "critical"
    if entry.get("wants_critical_layout"):
        return "critical"
    if int(counts.get("critical") or 0) > 0:
        return "critical"
    if not entry.get("wants_non_critical_line"):
        return "skip"
    nc = (
        int(counts.get("high") or 0)
        + int(counts.get("medium") or 0)
        + int(counts.get("low") or 0)
    )
    hl = (entry.get("headline") or "").strip()
    if nc > 0 or hl:
        return "non_critical"
    return "skip"


def _build_parent_text_and_blocks(
    notification_service: Any,
    *,
    github_org_display: str,
    status: str,
    scan_started_at: Optional[str],
    severity_totals: Dict[str, int],
    grand_total: int,
) -> Tuple[str, List[Dict[str, Any]]]:
    """Parent channel message: org header, running totals, severity, prioritize text, status.

    *status* is one of ``scanning``, ``completed``, or ``terminated`` (cancel / crash / new run).

    While *status* is ``scanning`` or ``terminated``, *severity_totals* / *grand_total* reflect
    cumulative totals for repos processed so far. When *status* is ``completed``, pass full-org totals.
    """
    period = (
        notification_service._format_scan_date(scan_started_at)
        if scan_started_at
        else "—"
    )
    sev = _severity_compact_shortcodes(severity_totals)
    if status == "completed":
        status_line = "*Status:* Completed :white_check_mark:"
        total_label = "*Total open issues:*"
        sev_label = "*By severity:*"
    elif status == "terminated":
        status_line = "*Status:* Terminated :x:"
        total_label = "*Total open issues (so far):*"
        sev_label = "*By severity (so far):*"
    else:
        status_line = "*Status:* Scanning :github_loading:"
        total_label = "*Total open issues (so far):*"
        sev_label = "*By severity (so far):*"

    fallback = (
        f"*Organization:* {github_org_display}\n"
        f"*Scan period started:* {period}\n"
        f"{total_label} {grand_total}\n"
        f"{sev_label} {sev}\n\n"
        f"Please prioritize and fix these security issues — assign owners, review DependOnMe "
        f"bulk-fix prompts, and merge fixes promptly.\n\n"
        f"{status_line}"
    )

    blocks: List[Dict[str, Any]] = [
        {
            "type": "section",
            "text": {
                "type": "mrkdwn",
                "text": (
                    f"*Organization:* {github_org_display}\n"
                    f"*Scan period started:* {period}\n"
                    f"{total_label} {grand_total}"
                ),
            },
        },
        {
            "type": "context",
            "elements": [
                {"type": "mrkdwn", "text": f"{sev_label} {sev}"},
            ],
        },
        {
            "type": "section",
            "text": {
                "type": "mrkdwn",
                "text": (
                    "Please prioritize and fix these security issues — assign owners, review DependOnMe "
                    "bulk-fix prompts, and merge fixes promptly."
                ),
            },
        },
        {
            "type": "section",
            "text": {"type": "mrkdwn", "text": status_line},
        },
    ]
    return fallback, blocks


def _org_scan_dm_recipient_slack_ids(settings: Any, repo: Dict[str, Any]) -> List[str]:
    """Mapped maintainer Slack ids, or a single test id when ``slack_org_scan_dm_test_user_id`` is set."""
    test_id = (getattr(settings, "slack_org_scan_dm_test_user_id", None) or "").strip()
    if test_id:
        return [test_id]
    return slack_maintainer_slack_user_ids_for_repo(repo)


def _bulk_fix_status_for_repo(repository_id: str) -> str:
    """Current AI-fix state for the repo ('idle' when there is no run)."""
    from models.json_store import bulk_fix_suggestions_store

    try:
        bf = bulk_fix_suggestions_store.find_one(repository_id=repository_id)
    except Exception:
        logger.exception("bulk fix status lookup failed for %s", repository_id)
        return "idle"
    return str((bf or {}).get("status") or "idle").strip().lower()


def _org_scan_dm_agent_choices(
    settings: Any, full_name: str, repository_id: str
) -> List[Dict[str, Any]]:
    """Buttons the Slack agent can act on for this repo, or [] to fall back to dashboard links.

    Each ``action`` is run as the clicking user's own message, so the agent's maintainer/admin
    gating applies per clicker and nothing here grants access. The set follows the repo's current
    fix state so a button never opens on an action that is already impossible — a fix that is
    ready offers the PR, a run in flight offers its status.
    """
    # The agent worker only runs when an app token is configured (see main.py startup); without
    # it no click would ever be handled, so plain links are strictly better.
    if not (getattr(settings, "slack_app_token", "") or "").strip():
        return []
    fn = (full_name or "").strip()
    if not fn:
        return []

    status = _bulk_fix_status_for_repo(repository_id)
    if status == "ready":
        return [
            {"label": "🚀 Create PR", "action": f"Create the fix PR for {fn}", "primary": True},
            {
                "label": "🔁 Regenerate fix",
                "action": f"Close any existing fix PR and trigger a fresh AI fix for {fn}",
            },
            {"label": "Copy Fix Prompt", "action": f"Give me the fix prompt for {fn}"},
        ]
    if status in ("generating", "pr_creating"):
        return [
            {"label": "⏳ Check fix status", "action": f"What is the fix status for {fn}?", "primary": True},
            {"label": "Copy Fix Prompt", "action": f"Give me the fix prompt for {fn}"},
        ]
    return [
        {"label": "🤖 Fix with AI", "action": f"Trigger an AI fix for {fn}", "primary": True},
        {"label": "Copy Fix Prompt", "action": f"Give me the fix prompt for {fn}"},
    ]


# Select whose chosen option carries an instruction; the agent handles it like a button click.
OPT_OUT_SELECT_ACTION_ID = "agent_choice_opt_out"


def _org_scan_dm_opt_out_element(full_name: str) -> Optional[Dict[str, Any]]:
    """"Not a maintainer?" dropdown: leave the repo, or keep it but silence its alerts.

    A labelled ``static_select`` rather than an unlabelled "⋯" overflow, so the way out of a
    repository someone does not own is readable without opening the menu. Both options run
    through the same agent path as the buttons, so the agent's own gating applies — a person can
    only remove *themselves* unless they are an admin.
    """
    fn = (full_name or "").strip()
    if not fn:
        return None
    return {
        "type": "static_select",
        "action_id": OPT_OUT_SELECT_ACTION_ID,
        "placeholder": {"type": "plain_text", "text": "Not a maintainer?", "emoji": False},
        "options": [
            {
                "text": {"type": "plain_text", "text": "🙋 Remove me from this repo", "emoji": True},
                "value": f"Remove me as a maintainer of {fn}",
            },
            {
                "text": {"type": "plain_text", "text": "🔕 Mute this repo's alerts", "emoji": True},
                "value": f"Mute my Slack alerts for {fn}",
            },
        ],
    }


def _org_scan_repo_dm_blocks(
    notification_service: Any,
    settings: Any,
    *,
    repository_id: str,
    full_name: str,
    last_scan_at: Optional[str],
    counts: Dict[str, int],
    bucket: str,
    entry: Dict[str, Any],
) -> List[Dict[str, Any]]:
    """Block Kit for **one repository** of a maintainer's scan DM — its own Slack message.

    Kept to a header line, a severity caption and one action row: the message is the root of the
    thread the agent answers in once a button is clicked, so it stays readable above a long run
    of progress updates.
    """
    sev_counts = {
        "critical": int(counts.get("critical") or 0),
        "high": int(counts.get("high") or 0),
        "medium": int(counts.get("medium") or 0),
        "low": int(counts.get("low") or 0),
    }
    scan_line = notification_service._format_scan_date(last_scan_at) if last_scan_at else "—"
    gh_url = f"https://github.com/{full_name}"
    header_repo = (
        f":github_logo: <{gh_url}|{full_name}>"
        if full_name
        else f"Repository {repository_id}"
    )

    blocks: List[Dict[str, Any]] = [
        {"type": "section", "text": {"type": "mrkdwn", "text": f"*{header_repo}*"}},
        {
            "type": "context",
            "elements": [
                {
                    "type": "mrkdwn",
                    "text": f"{_severity_compact_shortcodes(sev_counts)}  ·  Last scan: {scan_line}",
                }
            ],
        },
    ]

    fail_msg = (entry.get("failure_error") or "").strip()
    if fail_msg:
        blocks.append(
            {
                "type": "section",
                "text": {"type": "mrkdwn", "text": f"*Bulk fix PR error*\n```{fail_msg[:1200]}```"},
            }
        )

    base = (getattr(settings, "frontend_url", None) or "").rstrip("/")
    fix_remote = f"{base}/app/repos?bulkFix={repository_id}&tab=remote"
    fix_local = f"{base}/app/repos?bulkFix={repository_id}&tab=local"
    pr_url = (entry.get("pr_url") or "").strip()
    show_review_pr = bucket == "critical" and bool(pr_url)

    # "Review PR" links to GitHub, so it stays a plain link — and lives in its own block so the
    # agent's click receipt (which replaces the clicked action block) does not take it away.
    if show_review_pr:
        blocks.append(
            {
                "type": "actions",
                "block_id": f"org_scan_review_pr:{repository_id}",
                "elements": [
                    {
                        "type": "button",
                        "text": {"type": "plain_text", "text": "Review PR", "emoji": False},
                        "style": "primary",
                        "url": pr_url,
                    }
                ],
            }
        )

    elements: List[Dict[str, Any]] = []
    choices = _org_scan_dm_agent_choices(settings, full_name, repository_id)
    if choices:
        # Handled in-Slack by the agent (block_id/action_id must match its handler); clicking runs
        # the instruction as the CLICKER, so maintainer gating still applies per person.
        elements = [
            {
                "type": "button",
                "action_id": f"agent_choice_{i}",
                "text": {"type": "plain_text", "text": c["label"], "emoji": True},
                "value": c["action"],
                **({"style": "primary"} if c.get("primary") and not show_review_pr else {}),
            }
            for i, c in enumerate(choices)
        ]
    else:
        # No agent worker (or no repo name to instruct it with) — fall back to dashboard links so
        # the buttons are never dead.
        elements = [
            {
                "type": "button",
                "text": {"type": "plain_text", "text": "🤖 Fix with AI", "emoji": True},
                **({} if show_review_pr else {"style": "primary"}),
                "url": fix_remote,
            },
            {
                "type": "button",
                "text": {"type": "plain_text", "text": "Copy Fix Prompt", "emoji": False},
                "url": fix_local,
            },
        ]

    opt_out = _org_scan_dm_opt_out_element(full_name) if choices else None
    if opt_out:
        elements.append(opt_out)

    # The repo name in the block_id is what the click handler reports to the tracking channel,
    # and what tells it which repo's buttons to swap for a receipt.
    blocks.append(
        {
            "type": "actions",
            "block_id": f"agent_choices:{full_name or repository_id}",
            "elements": elements,
        }
    )
    return blocks


def _consolidated_dm_intro_blocks(
    slack_user_id: str,
    repo_count: int,
    *,
    stale_repo_count: int = 0,
    inactive_days: Optional[int] = None,
) -> List[Dict[str, Any]]:
    """Opening of the scan DM — the greeting carries it, no banner.

    The stale sentence is part of this greeting when this person also has unanswered stale
    repositories. Those rows follow the issue messages; they are not a second DM.
    """
    noun = "repository" if repo_count == 1 else "repositories"
    intro = (
        f"Hi <@{slack_user_id}> — our latest security scan found open issues in "
        f"*{repo_count} {noun}* you maintain."
    )
    if stale_repo_count > 0 and inactive_days:
        verb = "has" if stale_repo_count == 1 else "have"
        intro += (
            f" *{stale_repo_count} more* {verb} had no push for over "
            f"*{inactive_days}* days. Please confirm below whether each can be archived."
        )
    return [{"type": "section", "text": {"type": "mrkdwn", "text": intro}}]


def _build_consolidated_org_scan_dm_messages(
    notification_service: Any,
    settings: Any,
    *,
    slack_user_id: str,
    repos: List[Dict[str, Any]],
    stale_messages: Optional[List[Tuple[str, List[Dict[str, Any]], List[str]]]] = None,
    stale_repo_count: int = 0,
    inactive_days: Optional[int] = None,
) -> List[Tuple[str, List[Dict[str, Any]], List[str]]]:
    """(fallback_text, blocks, stale repository names) per Slack message.

    Greeting, then one message per issue repo, then the stale rows. The name list is empty
    for the greeting and for issue messages. Each stale message carries the names its own
    blocks were built from. Each issue repository is its own message so that clicking its
    buttons gives that repository its own thread — the agent's progress updates, fix diffs
    and PR links land under the repo they belong to instead of interleaving in one long
    conversation. The whole set is still sent once, at the end of a scan, rather than repo
    by repo as the scan runs. A person with no issue repos still gets the stale greeting
    and those rows.
    """
    stale_tail = list(stale_messages or [])
    if not repos and not stale_tail:
        return []

    messages: List[Tuple[str, List[Dict[str, Any]], List[str]]] = []
    if repos:
        total_repos = len(repos)
        noun = "repository" if total_repos == 1 else "repositories"
        messages.append(
            (
                f"Security scan summary — open issues in {total_repos} {noun} you maintain",
                _consolidated_dm_intro_blocks(
                    slack_user_id,
                    total_repos,
                    stale_repo_count=stale_repo_count if stale_tail else 0,
                    inactive_days=inactive_days,
                ),
                [],
            )
        )
    else:
        # Imported here so this module and the stale service do not import each other at load.
        from services.stale_repo_service import scan_stale_only_greeting

        greeting, greeting_blocks = scan_stale_only_greeting(
            slack_user_id,
            stale_repo_count,
            int(inactive_days or 0),
        )
        messages.append((greeting, greeting_blocks, []))

    for r in repos:
        open_total = sum(
            int(r["counts"].get(k) or 0) for k in ("critical", "high", "medium", "low")
        )
        issue_noun = "issue" if open_total == 1 else "issues"
        messages.append(
            (
                f"{r['full_name']} — {open_total} open {issue_noun}",
                _org_scan_repo_dm_blocks(
                    notification_service,
                    settings,
                    repository_id=r["repository_id"],
                    full_name=r["full_name"],
                    last_scan_at=r.get("last_scan_at"),
                    counts=r["counts"],
                    bucket=r["bucket"],
                    entry=r["entry"],
                ),
                [],
            )
        )

    messages.extend(stale_tail)
    return messages


def _queue_org_scan_repo_digest_dm(
    settings: Any,
    *,
    github_org: str,
    repository_id: str,
    repo_row: Dict[str, Any],
    odoc: Dict[str, Any],
) -> None:
    """Record who should hear about this repo — the DM itself goes out once, when the scan ends.

    Maintainers of many repositories used to get one DM per repository as the scan walked their
    org; the recipients are collected here instead and flushed by
    :func:`flush_consolidated_org_scan_dms` as a single summary per person per scan.
    """
    recipients = _org_scan_dm_recipient_slack_ids(settings, repo_row)
    if not recipients:
        logger.warning(
            "[OrgScan Slack digest] Maintainer DM skipped org=%s repo=%s — no Slack user ids "
            "(map maintainers in admin or set SLACK_ORG_SCAN_DM_TEST_USER_ID)",
            github_org,
            repository_id,
        )
        return

    _ensure_odoc_cumulative_fields(odoc)
    pending: Dict[str, Any] = odoc["pending_dm_recipients"]
    for slack_uid in recipients:
        ids = pending.get(slack_uid)
        if not isinstance(ids, list):
            ids = []
        if repository_id not in ids:
            ids.append(repository_id)
        pending[slack_uid] = ids
    logger.info(
        "[OrgScan Slack digest] Queued maintainer DM org=%s repo=%s recipients=%s",
        github_org,
        repository_id,
        len(recipients),
    )


def _still_a_dm_recipient(settings: Any, slack_user_id: str, repository_id: str) -> bool:
    """Is this person still on the repo's alert list at send time?

    Recipients are collected while the scan runs but messaged only at the end, so someone who
    muted the repo or left its maintainer list in between must drop out of the summary.
    """
    test_id = (getattr(settings, "slack_org_scan_dm_test_user_id", None) or "").strip()
    if test_id:
        return slack_user_id == test_id
    row = repositories_store.get_by_id(repository_id)
    if not isinstance(row, dict):
        # Repo row gone (archived and purged mid-scan) — trust what was queued.
        return True
    return slack_user_id in slack_maintainer_slack_user_ids_for_repo(row)


def _pending_dm_repo_payloads(
    settings: Any,
    slack_user_id: str,
    repository_ids: List[str],
    repos_by_id: Dict[str, Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """Resolve queued repo ids into render-ready rows, dropping ones that no longer qualify.

    Counts are read at send time, so a repo whose issues were fixed (or dismissed) while the scan
    was still running does not show up in the summary.
    """
    out: List[Dict[str, Any]] = []
    for rid in repository_ids:
        entry = repos_by_id.get(rid)
        if not isinstance(entry, dict):
            continue
        if not _still_a_dm_recipient(settings, slack_user_id, rid):
            logger.info(
                "[OrgScan Slack digest] Dropping repo=%s from summary DM to %s — no longer an "
                "alert recipient",
                rid,
                slack_user_id,
            )
            continue
        counts = _count_open_issues_by_severity(rid)
        bucket = _classify_repo_bucket(entry, counts)
        if bucket == "skip":
            continue
        last_scan = entry.get("last_scan_at")
        out.append(
            {
                "repository_id": rid,
                "full_name": (entry.get("full_name") or rid).strip(),
                "last_scan_at": last_scan if isinstance(last_scan, str) else None,
                "counts": counts,
                "bucket": bucket,
                "entry": entry,
            }
        )
    # Worst first, so the repo that needs attention is not below the fold.
    out.sort(
        key=lambda r: (
            -int(r["counts"].get("critical") or 0),
            -sum(int(r["counts"].get(k) or 0) for k in ("critical", "high", "medium", "low")),
            r["full_name"].lower(),
        )
    )
    return out


def _collect_pending_dms(
    by_org: Dict[str, Any],
) -> Tuple[Dict[str, List[str]], Dict[str, Dict[str, Any]], Dict[str, Set[str]]]:
    """Merge every org's queued recipients into one plan.

    Returns ``(repo_ids_by_slack_user, digest_entry_by_repo_id, org_keys_by_slack_user)`` — a
    maintainer who owns repositories in two GitHub orgs still gets exactly one DM.
    """
    by_user: Dict[str, List[str]] = {}
    entries: Dict[str, Dict[str, Any]] = {}
    orgs_by_user: Dict[str, Set[str]] = {}
    for org_key, odoc in by_org.items():
        if not isinstance(odoc, dict):
            continue
        repos_map = odoc.get("repos")
        if isinstance(repos_map, dict):
            for rid, entry in repos_map.items():
                if isinstance(entry, dict):
                    entries.setdefault(str(rid), entry)
        pending = odoc.get("pending_dm_recipients")
        if not isinstance(pending, dict):
            continue
        for slack_uid, rids in pending.items():
            if not isinstance(rids, list):
                continue
            bucket = by_user.setdefault(str(slack_uid), [])
            for rid in rids:
                rid_s = str(rid)
                if rid_s not in bucket:
                    bucket.append(rid_s)
            if rids:
                orgs_by_user.setdefault(str(slack_uid), set()).add(_norm_org_key(str(org_key)))
    return by_user, entries, orgs_by_user


def _record_dm_delivery(by_org: Dict[str, Any], org_keys: Set[str], slack_uid: str) -> None:
    """Mark a delivered DM against every org it covered (drives the completion-thread footer)."""
    for ok in org_keys:
        odoc = by_org.get(ok)
        if not isinstance(odoc, dict):
            continue
        _ensure_odoc_cumulative_fields(odoc)
        dmed = odoc["dmed_slack_ids"]
        if slack_uid not in dmed:
            dmed.append(slack_uid)


def _stale_dm_recipient_ids_by_org(settings: Any) -> Dict[str, Set[str]]:
    """Slack ids the scan flush will ask about unanswered stale repos, keyed by org.

    A preview completion footer is posted before that flush, so these people are not in
    ``dmed_slack_ids`` or the issue queue yet. A missing day count or a failed report read
    means there is nothing to add.
    """
    from services.stale_repo_service import load_stale_scan_dm_plan

    try:
        plan = load_stale_scan_dm_plan(settings)
    except Exception:
        logger.exception("[OrgScan Slack digest] Stale-repository recipient count failed")
        return {}
    grouped: Dict[str, Set[str]] = {}
    for slack_uid, entry in plan.items():
        if not isinstance(entry, dict) or not str(slack_uid).strip():
            continue
        orgs = entry.get("orgs") or set()
        for org_name in orgs:
            key = _norm_org_key(str(org_name))
            if key:
                grouped.setdefault(key, set()).add(str(slack_uid))
    return grouped


def _summary_dm_recipient_count(
    odoc: Dict[str, Any],
    extra_slack_ids: Optional[Set[str]] = None,
) -> int:
    """Developers this org's repos reach by DM — delivered, or still queued for the run's flush.

    An org whose repos all finished early (``ORG_SCAN_MAX_REPOS_PER_ORG`` previews) is finalized
    before the DMs go out, so the queue has to count too or its thread would claim zero.
    ``extra_slack_ids`` is the stale-only queue for that same reason: those people are not in
    ``pending_dm_recipients``.
    """
    _ensure_odoc_cumulative_fields(odoc)
    ids: Set[str] = {str(x) for x in odoc["dmed_slack_ids"] if str(x).strip()}
    for slack_uid, rids in odoc["pending_dm_recipients"].items():
        if isinstance(rids, list) and rids:
            ids.add(str(slack_uid))
    for slack_uid in extra_slack_ids or ():
        if str(slack_uid).strip():
            ids.add(str(slack_uid))
    return len(ids)


def _clear_pending_dms(by_org: Dict[str, Any]) -> None:
    for odoc in by_org.values():
        if isinstance(odoc, dict):
            odoc["pending_dm_recipients"] = {}


def _stale_archive_dm_events(
    slack_user_id: str,
    names: List[str],
    *,
    status: str,
    run_id: str,
) -> List[Dict[str, str]]:
    """One archive-question log row per named repository. A blank name is left out."""
    return [
        {
            "full_name": name,
            "kind": "stale_archive",
            "slack_user_id": slack_user_id,
            "status": status,
            "run_id": run_id,
        }
        for name in names
        if str(name).strip()
    ]


async def flush_consolidated_org_scan_dms(
    notification_service: Any,
    settings: Any,
    slack_token: str,
    by_org: Dict[str, Any],
) -> None:
    """Send each maintainer a single DM covering every repository this scan flagged for them.

    Mutates *by_org* (delivery bookkeeping + queue clearing); the caller persists it.
    """
    from services.stale_repo_service import append_dm_log, load_stale_scan_dm_plan

    by_user, entries, orgs_by_user = _collect_pending_dms(by_org)
    try:
        stale_plan = load_stale_scan_dm_plan(settings)
    except Exception:
        logger.exception("[OrgScan Slack digest] Stale-repository DM plan failed")
        stale_plan = {}
    # Issue recipients first, then people whose only items this scan are stale repos.
    # Stale names are not pushed into pending_dm_recipients: those values are security-scan ids.
    slack_user_ids = list(by_user.keys())
    for slack_uid in stale_plan:
        if slack_uid not in by_user:
            slack_user_ids.append(slack_uid)
    if not slack_user_ids:
        logger.info("[OrgScan Slack digest] No maintainer DMs queued for this run")
        return

    prog = org_scan_progress_store.get()
    run_raw = prog.get("scan_batch_run_id") if isinstance(prog, dict) else None
    run_id = str(run_raw).strip() if run_raw else ""

    for slack_uid in slack_user_ids:
        rids = by_user.get(slack_uid) or []
        repos = _pending_dm_repo_payloads(settings, slack_uid, rids, entries) if rids else []
        stale = stale_plan.get(slack_uid)
        stale = stale if isinstance(stale, dict) else None
        stale_messages = list((stale or {}).get("messages") or [])
        messages = _build_consolidated_org_scan_dm_messages(
            notification_service,
            settings,
            slack_user_id=slack_uid,
            repos=repos,
            stale_messages=stale_messages,
            stale_repo_count=int((stale or {}).get("repo_count") or 0),
            inactive_days=(stale or {}).get("inactive_days"),
        )
        if not messages:
            logger.info(
                "[OrgScan Slack digest] Consolidated DM skipped slack_user=%s — every queued repo "
                "is clean now, or they opted out of all of them",
                slack_uid,
            )
            continue
        logger.info(
            "[OrgScan Slack digest] Sending consolidated DM slack_user=%s repos=%s parts=%s",
            slack_uid,
            len(repos),
            len(messages),
        )
        delivered = True
        err_dm = ""
        failed_at: Optional[int] = None
        dm_events: List[Dict[str, str]] = []
        for idx, (fallback, blocks, names) in enumerate(messages):
            if idx:
                # Slack's per-channel posting limit is about one message a second and the client
                # does not retry a 429, so space the run out rather than lose the tail of it.
                await asyncio.sleep(_DM_MESSAGE_INTERVAL_SEC)
            try:
                ok_dm, err_dm = await notification_service.send_bot_dm_blocks_to_slack_user_id(
                    slack_token, slack_uid, fallback, blocks
                )
            except Exception:
                delivered = False
                failed_at = idx
                err_dm = "chat.postMessage failed"
                logger.exception(
                    "[OrgScan Slack digest] Consolidated DM failed slack_user=%s part=%s/%s",
                    slack_uid,
                    idx + 1,
                    len(messages),
                )
                break
            if not ok_dm:
                delivered = False
                failed_at = idx
                logger.warning(
                    "[OrgScan Slack digest] Consolidated DM failed slack_user=%s part=%s/%s: %s",
                    slack_uid,
                    idx + 1,
                    len(messages),
                    err_dm,
                )
                break
            dm_events.extend(
                _stale_archive_dm_events(slack_uid, names, status="success", run_id=run_id)
            )
        if failed_at is not None:
            for _fallback, _blocks, names in messages[failed_at:]:
                dm_events.extend(
                    _stale_archive_dm_events(slack_uid, names, status="failure", run_id=run_id)
                )
        if dm_events:
            append_dm_log(dm_events)

        if delivered:
            org_keys = set(orgs_by_user.get(slack_uid) or set())
            if stale:
                for org_name in stale.get("orgs") or set():
                    key = _norm_org_key(str(org_name))
                    if key:
                        org_keys.add(key)
            _record_dm_delivery(by_org, org_keys, slack_uid)

    _clear_pending_dms(by_org)


async def seed_org_scan_slack_digest_parents(
    notification_service: Any,
    settings: Any,
    orgs: List[str],
) -> None:
    """Post one *scanning* parent message per GitHub org.

    Slack calls run **in parallel** (one per org) so digest seed does not serialize on slow networks.
    """
    if not orgs:
        return
    if not (getattr(settings, "slack_org_scan_notify_channel", None) or "").strip() and not (
        getattr(settings, "slack_org_scan_notify_channels", None) or {}
    ):
        logger.info(
            "Org-scan Slack digest seed skipped — set SLACK_ORG_SCAN_NOTIFY_CHANNEL to enable"
        )
        return
    slack_token, _ = notification_service._resolve_slack_bot_token()
    if not slack_token:
        logger.warning("Org-scan Slack digest seed skipped — SLACK_BOT_TOKEN not configured")
        return

    jobs: List[Tuple[str, str, str, str, List[Dict[str, Any]]]] = []
    async with _digest_lock:
        raw = org_scan_slack_digest_store.get()
        by_org = _digest_get_by_org(raw, settings)
        prog = org_scan_progress_store.get()
        scan_started_at = prog.get("started_at") if isinstance(prog, dict) else None
        if not isinstance(scan_started_at, str):
            scan_started_at = None

        for org_raw in orgs:
            ok = _norm_org_key(org_raw)
            if not ok:
                continue
            by_org.setdefault(ok, _empty_org_doc())
            odoc = by_org[ok]
            if odoc.get("message_ts") and odoc.get("channel"):
                continue

            target = slack_org_scan_channel_for_org(settings, ok)
            if not target:
                continue

            display = _display_org_name(settings, ok)
            z = _zero_severity_counts()
            parent_text, parent_blocks = _build_parent_text_and_blocks(
                notification_service,
                github_org_display=display,
                status="scanning",
                scan_started_at=scan_started_at,
                severity_totals=z,
                grand_total=0,
            )
            jobs.append((ok, target, display, parent_text, parent_blocks))

    if not jobs:
        return

    async def _post_one(
        job: Tuple[str, str, str, str, List[Dict[str, Any]]],
    ) -> Tuple[str, str, str, bool, str, Optional[str], Optional[str]]:
        ok_key, target, display, parent_text, parent_blocks = job
        post_ok, err, ts, posted_ch = await notification_service.send_message_to_slack_channel_blocks(
            slack_token, target, parent_text, parent_blocks
        )
        return ok_key, target, display, post_ok, err, ts, posted_ch

    results = await asyncio.gather(*[_post_one(j) for j in jobs], return_exceptions=True)

    async with _digest_lock:
        raw = org_scan_slack_digest_store.get()
        by_org = _digest_get_by_org(raw, settings)
        prog = org_scan_progress_store.get()
        scan_started_at = prog.get("started_at") if isinstance(prog, dict) else None
        if not isinstance(scan_started_at, str):
            scan_started_at = None

        for r in results:
            if isinstance(r, Exception):
                logger.warning("Org-scan Slack digest seed task failed: %s", r)
                continue
            ok_key, target, display, post_ok, err, ts, posted_ch = r
            if not post_ok or not ts:
                logger.warning("Org-scan Slack digest seed failed org=%s: %s", ok_key, err)
                continue
            by_org.setdefault(ok_key, _empty_org_doc())
            odoc = by_org[ok_key]
            odoc["message_ts"] = ts
            odoc["channel"] = posted_ch or notification_service.normalize_slack_chat_channel(
                target
            )
            odoc["scan_started_at"] = scan_started_at
            by_org[ok_key] = odoc
            logger.info(
                "[OrgScan Slack digest] Seeded parent org=%s ts=%s channel=%s",
                ok_key,
                ts,
                odoc["channel"],
            )

        org_scan_slack_digest_store.set(_digest_wrap(by_org))


async def append_org_scan_slack_digest_repo(
    notification_service: Any,
    settings: Any,
    repo: Dict[str, Any],
    repository_id: str,
    *,
    kind: str,
    headline: Optional[str] = None,
    pr_url: Optional[str] = None,
    pr_number: Optional[int] = None,
    stats: Any = None,
    critical_open_count: Optional[int] = None,
    error_text: Optional[str] = None,
) -> None:
    """Merge repo state, ``chat.update`` the org summary parent, and post one channel line per repo (first inclusion)."""
    github_org = _github_org_from_repo(repo, repository_id)
    if not github_org:
        logger.warning(
            "Org-scan Slack digest skipped — cannot derive org from full_name=%s",
            repo.get("full_name"),
        )
        return

    target = slack_org_scan_channel_for_org(settings, github_org)
    if not target:
        logger.info(
            "Org-scan Slack digest skipped — set SLACK_ORG_SCAN_NOTIFY_CHANNEL (or per-org map) to enable"
        )
        return
    slack_token, _ = notification_service._resolve_slack_bot_token()
    if not slack_token:
        logger.warning("Org-scan Slack digest skipped — SLACK_BOT_TOKEN not configured")
        return

    incoming: Dict[str, Any] = {
        "full_name": repo.get("full_name") or repository_id,
        "last_scan_at": repo.get("last_scan_at"),
        "headline": headline,
        "pr_url": pr_url,
        "pr_number": pr_number,
        "stats": stats,
        "failure_error": (error_text or "")[:1200] if kind == "bulk_pr_failure" else None,
    }
    for _k in ("maintainer_display_logins", "slack_mention_ignore_logins"):
        if _k in repo and repo.get(_k) is not None:
            incoming[_k] = repo[_k]
    if kind == "non_critical":
        incoming["wants_non_critical_line"] = True
        incoming["wants_critical_layout"] = False
    elif kind == "critical_pr":
        incoming["wants_critical_layout"] = True
        incoming["wants_non_critical_line"] = True
        if critical_open_count is not None:
            incoming["critical_open_count"] = int(critical_open_count)
    elif kind == "bulk_pr_failure":
        incoming["wants_critical_layout"] = True
        incoming["wants_non_critical_line"] = False
    else:
        logger.warning("append_org_scan_slack_digest_repo: unknown kind=%s", kind)
        return

    async with _digest_lock:
        raw = org_scan_slack_digest_store.get()
        by_org = _digest_get_by_org(raw, settings)
        by_org.setdefault(github_org, _empty_org_doc())
        odoc = by_org[github_org]

        repos_map: Dict[str, Any] = dict(odoc.get("repos") or {})
        repos_map[repository_id] = _merge_repo_row(
            repos_map.get(repository_id) if isinstance(repos_map.get(repository_id), dict) else None,
            incoming,
        )

        prog = org_scan_progress_store.get()
        scan_started_at = odoc.get("scan_started_at")
        if not isinstance(scan_started_at, str):
            scan_started_at = prog.get("started_at") if isinstance(prog, dict) else None
        if isinstance(scan_started_at, str):
            odoc["scan_started_at"] = scan_started_at

        odoc["repos"] = repos_map
        _ensure_odoc_cumulative_fields(odoc)

        org_display = _display_org_name(settings, github_org)

        entry = repos_map.get(repository_id)
        if not isinstance(entry, dict):
            by_org[github_org] = odoc
            org_scan_slack_digest_store.set(_digest_wrap(by_org))
            return
        counts = _count_open_issues_by_severity(repository_id)
        bucket = _classify_repo_bucket(entry, counts)

        post_repo_channel_message = False
        if bucket != "skip":
            _ensure_odoc_cumulative_fields(odoc)
            ids_before = odoc["cumulative_thread_repo_ids"]
            post_repo_channel_message = repository_id not in ids_before
            _apply_thread_reply_to_cumulative(odoc, repository_id)

        cum_totals, cum_grand = _cumulative_totals_from_odoc(odoc)
        parent_text, parent_blocks = _build_parent_text_and_blocks(
            notification_service,
            github_org_display=org_display,
            status="scanning",
            scan_started_at=scan_started_at if isinstance(scan_started_at, str) else None,
            severity_totals=cum_totals,
            grand_total=cum_grand,
        )

        message_ts = odoc.get("message_ts")
        channel = odoc.get("channel")

        posted_new_parent = False
        if not message_ts or not channel:
            ok, err, ts, posted_ch = await notification_service.send_message_to_slack_channel_blocks(
                slack_token, target, parent_text, parent_blocks
            )
            if not ok or not ts:
                logger.warning("Org-scan Slack digest parent post failed: %s", err)
                return
            odoc["message_ts"] = ts
            odoc["channel"] = posted_ch or notification_service.normalize_slack_chat_channel(
                target
            )
            message_ts = ts
            channel = odoc["channel"]
            posted_new_parent = True
            by_org[github_org] = odoc
            org_scan_slack_digest_store.set(_digest_wrap(by_org))
            logger.info(
                "[OrgScan Slack digest] Posted parent org=%s ts=%s channel=%s",
                github_org,
                ts,
                channel,
            )

        ok_u = True
        err_u = ""
        if not posted_new_parent:
            ok_u, err_u = await notification_service.chat_update_channel_message(
                slack_token,
                str(channel),
                str(message_ts),
                parent_text,
                parent_blocks,
            )
        by_org[github_org] = odoc
        org_scan_slack_digest_store.set(_digest_wrap(by_org))
        if not ok_u:
            logger.warning(
                "Org-scan Slack digest parent update failed (%s) — state saved",
                err_u,
            )
        else:
            logger.info(
                "[OrgScan Slack digest] Parent digest org=%s repo_id=%s parent_ts=%s",
                github_org,
                repository_id,
                message_ts,
            )

        if (
            post_repo_channel_message
            and bucket != "skip"
            and message_ts
            and channel
        ):
            try:
                _queue_org_scan_repo_digest_dm(
                    settings,
                    github_org=github_org,
                    repository_id=repository_id,
                    repo_row=repo,
                    odoc=odoc,
                )
                by_org[github_org] = odoc
                org_scan_slack_digest_store.set(_digest_wrap(by_org))
            except Exception:
                logger.exception(
                    "[OrgScan Slack digest] Queueing maintainer DM failed org=%s repo_id=%s",
                    github_org,
                    repository_id,
                )


async def finalize_org_scan_slack_digest_one_org(
    notification_service: Any,
    settings: Any,
    org_key: str,
    *,
    outcome: str = "completed",
) -> bool:
    """Finalize a single GitHub org's digest parent (and completion thread when *completed*).

    Used when ``ORG_SCAN_MAX_REPOS_PER_ORG`` preview caps are on: each org can be closed in Slack
    as soon as its last repo in the run finishes, without waiting for other orgs.

    Returns True if the parent message was updated successfully on Slack.
    """
    target_default = (getattr(settings, "slack_org_scan_notify_channel", None) or "").strip()
    if not target_default and not (getattr(settings, "slack_org_scan_notify_channels", None) or {}):
        return False
    slack_token, _ = notification_service._resolve_slack_bot_token()
    if not slack_token:
        return False

    nk = _norm_org_key(org_key)
    use_terminated = outcome == "terminated"

    async with _digest_lock:
        raw = org_scan_slack_digest_store.get()
        by_org = _digest_get_by_org(raw, settings)
        odoc = by_org.get(nk)
        if not isinstance(odoc, dict):
            return False
        message_ts = odoc.get("message_ts")
        channel = odoc.get("channel")
        if not message_ts or not channel:
            return False
        prog = org_scan_progress_store.get()
        scan_started_at_fallback = prog.get("started_at") if isinstance(prog, dict) else None
        scan_started_at = odoc.get("scan_started_at") or scan_started_at_fallback
        org_display = _display_org_name(settings, nk)
        _ensure_odoc_cumulative_fields(odoc)
        # Posted before the end-of-run flush, so stale-only maintainers are still only in the plan.
        stale_ids = _stale_dm_recipient_ids_by_org(settings).get(nk, set())
        dmed_n = _summary_dm_recipient_count(odoc, stale_ids)
        if use_terminated:
            final_totals, final_grand = _cumulative_totals_from_odoc(odoc)
            parent_text, parent_blocks = _build_parent_text_and_blocks(
                notification_service,
                github_org_display=org_display,
                status="terminated",
                scan_started_at=scan_started_at if isinstance(scan_started_at, str) else None,
                severity_totals=final_totals,
                grand_total=final_grand,
            )
            log_suffix = "Terminated"
        else:
            final_totals, final_grand = _aggregate_totals_for_github_org(nk)
            parent_text, parent_blocks = _build_parent_text_and_blocks(
                notification_service,
                github_org_display=org_display,
                status="completed",
                scan_started_at=scan_started_at if isinstance(scan_started_at, str) else None,
                severity_totals=final_totals,
                grand_total=final_grand,
            )
            log_suffix = "Completed"
        ok, err = await notification_service.chat_update_channel_message(
            slack_token,
            str(channel),
            str(message_ts),
            parent_text,
            parent_blocks,
        )
        if ok:
            logger.info(
                "[OrgScan Slack digest] Finalized parent org=%s ts=%s (%s)",
                nk,
                message_ts,
                log_suffix,
            )
            if not use_terminated and not odoc.get("slack_completion_thread_done"):
                logger.info(
                    "[OrgScan Slack digest] About to send completion thread org=%s channel=%s parent_ts=%s",
                    nk,
                    channel,
                    message_ts,
                )
                ok_th = await _post_org_scan_completion_thread_replies(
                    notification_service,
                    slack_token,
                    str(channel),
                    str(message_ts),
                    org_display,
                    nk,
                    dmed_n,
                    odoc,
                )
                if ok_th:
                    odoc["slack_completion_thread_done"] = True
                if not ok_th:
                    logger.warning(
                        "Org-scan Slack digest completion thread failed org=%s (one or more parts)",
                        nk,
                    )
        else:
            logger.warning("Org-scan Slack digest finalize failed org=%s: %s", nk, err)

        by_org[nk] = odoc
        org_scan_slack_digest_store.set(_digest_wrap(by_org))
        return bool(ok)


async def finalize_org_scan_slack_digest(
    notification_service: Any,
    settings: Any,
    *,
    outcome: str = "completed",
    skip_org_keys: Optional[Set[str]] = None,
) -> None:
    """Mark each org's parent message *Completed* or *Terminated* when the org scan run ends.

    *skip_org_keys* — normalized lower org keys already finalized (e.g. preview per-org close);
    those orgs are skipped so completion thread is not duplicated.
    """
    target_default = (getattr(settings, "slack_org_scan_notify_channel", None) or "").strip()
    if not target_default and not (getattr(settings, "slack_org_scan_notify_channels", None) or {}):
        return
    slack_token, _ = notification_service._resolve_slack_bot_token()
    if not slack_token:
        return

    use_terminated = outcome == "terminated"
    skip_norm: Set[str] = set()
    if skip_org_keys:
        skip_norm = {_norm_org_key(x) for x in skip_org_keys if str(x).strip()}

    async with _digest_lock:
        raw = org_scan_slack_digest_store.get()
        by_org = _digest_get_by_org(raw, settings)

        # One DM per maintainer for the whole run, sent before the parents are finalized so the
        # completion threads can report the real delivery count.
        try:
            await flush_consolidated_org_scan_dms(
                notification_service, settings, slack_token, by_org
            )
        except Exception:
            logger.exception("[OrgScan Slack digest] Consolidated maintainer DM flush failed")
        org_scan_slack_digest_store.set(_digest_wrap(by_org))
        # Flush already recorded successful stale-only DMs. Union the plan as well so an org
        # finalized on this path still counts a stale recipient the same way the preview footer
        # counts the issue queue before send. The set dedupes people already in dmed_slack_ids.
        stale_ids_by_org = _stale_dm_recipient_ids_by_org(settings)

        prog = org_scan_progress_store.get()
        scan_started_at_fallback = prog.get("started_at") if isinstance(prog, dict) else None

        for org_key, odoc in list(by_org.items()):
            nk = _norm_org_key(org_key)
            if skip_norm and nk in skip_norm:
                continue
            if not isinstance(odoc, dict):
                continue
            message_ts = odoc.get("message_ts")
            channel = odoc.get("channel")
            if not message_ts or not channel:
                continue
            try:
                scan_started_at = odoc.get("scan_started_at") or scan_started_at_fallback
                org_display = _display_org_name(settings, nk)
                _ensure_odoc_cumulative_fields(odoc)
                dmed_n_batch = _summary_dm_recipient_count(
                    odoc, stale_ids_by_org.get(nk, set())
                )
                if use_terminated:
                    final_totals, final_grand = _cumulative_totals_from_odoc(odoc)
                    parent_text, parent_blocks = _build_parent_text_and_blocks(
                        notification_service,
                        github_org_display=org_display,
                        status="terminated",
                        scan_started_at=scan_started_at if isinstance(scan_started_at, str) else None,
                        severity_totals=final_totals,
                        grand_total=final_grand,
                    )
                    log_suffix = "Terminated"
                else:
                    final_totals, final_grand = _aggregate_totals_for_github_org(nk)
                    parent_text, parent_blocks = _build_parent_text_and_blocks(
                        notification_service,
                        github_org_display=org_display,
                        status="completed",
                        scan_started_at=scan_started_at if isinstance(scan_started_at, str) else None,
                        severity_totals=final_totals,
                        grand_total=final_grand,
                    )
                    log_suffix = "Completed"
                ok, err = await notification_service.chat_update_channel_message(
                    slack_token,
                    str(channel),
                    str(message_ts),
                    parent_text,
                    parent_blocks,
                )
                if ok:
                    logger.info(
                        "[OrgScan Slack digest] Finalized parent org=%s ts=%s (%s)",
                        nk,
                        message_ts,
                        log_suffix,
                    )
                    if not use_terminated and not odoc.get("slack_completion_thread_done"):
                        logger.info(
                            "[OrgScan Slack digest] About to send completion thread org=%s channel=%s parent_ts=%s",
                            nk,
                            channel,
                            message_ts,
                        )
                        ok_th = await _post_org_scan_completion_thread_replies(
                            notification_service,
                            slack_token,
                            str(channel),
                            str(message_ts),
                            org_display,
                            nk,
                            dmed_n_batch,
                            odoc,
                        )
                        if ok_th:
                            odoc["slack_completion_thread_done"] = True
                        if not ok_th:
                            logger.warning(
                                "Org-scan Slack digest completion thread failed org=%s (one or more parts)",
                                nk,
                            )
                else:
                    logger.warning("Org-scan Slack digest finalize failed org=%s: %s", nk, err)

                by_org[nk] = odoc
                org_scan_slack_digest_store.set(_digest_wrap(by_org))
            except Exception:
                logger.exception(
                    "Org-scan Slack digest batch finalize failed for org=%s — continuing with other orgs",
                    nk,
                )

