"""Flag organization repositories whose last push is older than a saved day count.

The day count is stored with the report. Nothing is flagged until an admin saves one.
"""

from __future__ import annotations

import logging
import re
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set, Tuple, Union

from config import Settings
from models.json_store import (
    maintainer_slack_mappings_store,
    now_iso,
    repositories_store,
    security_issues_store,
    stale_repo_archive_store,
    stale_repo_dm_log_store,
    stale_repos_store,
)

logger = logging.getLogger(__name__)

INACTIVE_DAYS_MIN = 1
INACTIVE_DAYS_MAX = 3650

_GITHUB_URL = re.compile(r"^https://github\.com/[^/\s]+/[^/\s]+/?$")
_REPO_FULL_NAME = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
# Slack section text is capped at 3000 characters. Keep each chunk well under that.
_SLACK_LINES_PER_BLOCK = 15
_SLACK_MAX_BLOCKS = 45
# Slack allows 50 blocks per message; one section per repository leaves room for a header.
_SLACK_ARCHIVE_ROWS_PER_MESSAGE = 45
_SLACK_ALERT_MAX_REPOS = 200

# Slack rejects a whole message when any menu option value is longer than this.
_SLACK_OPTION_VALUE_MAX = 150
_SLACK_BLOCK_ID_MAX = 255

# The repository name lives on the block id. Option values stay "archive" / "keep" so a long
# owner/repo cannot blow past Slack's option-value limit and take the rest of the alert with it.
STALE_ARCHIVE_SELECT_ACTION_ID = "agent_choice_stale_archive"
STALE_ARCHIVE_BLOCK_PREFIX = "stale_archive:"
ARCHIVE_DECISIONS = ("archive", "keep")
DM_LOG_KINDS = ("stale_archive",)
DM_LOG_PER_REPO_CAP = 50
_SLACK_MEMBER_ID = re.compile(r"^[UW][A-Z0-9]{2,32}$")
_GITHUB_LOGIN = re.compile(r"^[A-Za-z0-9_.-]{1,80}$")


def coerce_inactive_days(value: Any) -> Optional[int]:
    """Return a saved day count, or None when nothing valid is stored."""
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, int):
        number = value
    elif isinstance(value, str) and value.strip().isdigit():
        number = int(value.strip())
    else:
        return None
    if number < INACTIVE_DAYS_MIN or number > INACTIVE_DAYS_MAX:
        return None
    return number


def validate_inactive_days(value: Any) -> int:
    """Accept a whole number of days in the allowed range. Raise ValueError otherwise."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(
            f"inactive_days must be a whole number from {INACTIVE_DAYS_MIN} to {INACTIVE_DAYS_MAX}"
        )
    if value < INACTIVE_DAYS_MIN or value > INACTIVE_DAYS_MAX:
        raise ValueError(
            f"inactive_days must be a whole number from {INACTIVE_DAYS_MIN} to {INACTIVE_DAYS_MAX}"
        )
    return value


def days_since_push(pushed_at: Any, now: datetime) -> Optional[int]:
    """Whole days since GitHub ``pushed_at``. None when the timestamp cannot be read."""
    if not isinstance(pushed_at, str) or not pushed_at.strip():
        return None
    raw = pushed_at.strip().replace("Z", "+00:00")
    try:
        pushed = datetime.fromisoformat(raw)
    except ValueError:
        return None
    if pushed.tzinfo is None:
        pushed = pushed.replace(tzinfo=timezone.utc)
    if now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)
    delta = now.astimezone(timezone.utc) - pushed.astimezone(timezone.utc)
    if delta.total_seconds() < 0:
        return 0
    return delta.days


def classify_repository(
    gh: Dict[str, Any],
    inactive_days: int,
    issue_counts: Dict[str, Dict[str, int]],
    now: datetime,
) -> Optional[Dict[str, Any]]:
    """Return a stale row when the last push is older than ``inactive_days``."""
    if not isinstance(gh, dict) or gh.get("archived"):
        return None
    full_name = str(gh.get("full_name") or "").strip()
    if "/" not in full_name:
        return None
    days = days_since_push(gh.get("pushed_at"), now)
    if days is None or days <= inactive_days:
        return None
    counts = issue_counts.get(full_name.lower()) or {}
    dependabot = int(counts.get("dependabot") or 0)
    secret_scanning = int(counts.get("secret_scanning") or 0)
    code_scanning = int(counts.get("code_scanning") or 0)
    html_url = str(gh.get("html_url") or "").strip()
    if not _GITHUB_URL.match(html_url):
        html_url = f"https://github.com/{full_name}"
    return {
        "full_name": full_name,
        "html_url": html_url,
        "last_push_at": gh.get("pushed_at"),
        "days_inactive": days,
        "inactive_days": inactive_days,
        "visibility": "private" if gh.get("private") else "public",
        "open_dependabot": dependabot,
        "open_secret_scanning": secret_scanning,
        "open_code_scanning": code_scanning,
        "open_security_issues": dependabot + secret_scanning + code_scanning,
    }


def classify_org_repos(
    gh_repos: List[Dict[str, Any]],
    inactive_days: int,
    issue_counts: Dict[str, Dict[str, int]],
    now: Optional[datetime] = None,
) -> List[Dict[str, Any]]:
    """Stale rows for one org, most inactive first."""
    moment = now or datetime.now(timezone.utc)
    rows: List[Dict[str, Any]] = []
    for gh in gh_repos:
        row = classify_repository(gh, inactive_days, issue_counts, moment)
        if row is not None:
            rows.append(row)
    rows.sort(key=lambda row: (-int(row["days_inactive"]), str(row["full_name"]).lower()))
    return rows


def empty_issue_counts() -> Dict[str, int]:
    return {"dependabot": 0, "secret_scanning": 0, "code_scanning": 0}


def load_report() -> Dict[str, Any]:
    """Persisted stale report from GCS. ``{}`` when the document does not exist yet."""
    doc = stale_repos_store.get()
    return doc if isinstance(doc, dict) else {}


def save_report(doc: Dict[str, Any]) -> None:
    """Replace the stale report.

    Unanswered repositories are asked again on each scan, the same way open issues are,
    so this document does not keep a record of who was already asked. A leftover
    ``stale_archive_dm_sent`` field from older writes is dropped on the next save.
    """
    outgoing = dict(doc)
    outgoing.pop("stale_archive_dm_sent", None)
    stale_repos_store.set(outgoing)


def valid_repo_full_name(full_name: Any) -> Optional[str]:
    """``owner/repo`` when it is a plain GitHub name, else None."""
    name = str(full_name or "").strip()
    if not _REPO_FULL_NAME.match(name):
        return None
    if any(part in (".", "..") for part in name.split("/")):
        return None
    return name


def stale_row_for(full_name: str) -> Optional[Dict[str, Any]]:
    """The stored stale row for ``owner/repo``, or None when the repository is not stale."""
    key = str(full_name or "").strip().lower()
    if not key:
        return None
    for entry in report_view(load_report()).get("orgs") or []:
        for repo in entry.get("repos") or []:
            if str(repo.get("full_name") or "").strip().lower() == key:
                return repo
    return None


def load_archive_decisions() -> Dict[str, Dict[str, Any]]:
    """Archive decisions keyed by lowercased ``owner/repo``. Empty when the store cannot be read."""
    try:
        raw = stale_repo_archive_store.get()
    except Exception:
        logger.warning("Could not read stale-repo archive decisions", exc_info=True)
        return {}
    if not isinstance(raw, dict):
        return {}
    return {
        str(key).lower(): value
        for key, value in raw.items()
        if isinstance(value, dict) and value.get("decision") in ARCHIVE_DECISIONS
    }


def archive_status(decision: Optional[Dict[str, Any]]) -> str:
    """``archive`` (confirmed, archived manually later), ``keep``, or ``pending``."""
    if not isinstance(decision, dict):
        return "pending"
    value = decision.get("decision")
    return value if value in ARCHIVE_DECISIONS else "pending"


def archive_choice_from_option(value: Any) -> Optional[str]:
    """``archive`` or ``keep`` from a menu value, including alerts posted before values were shortened."""
    raw = str(value or "").strip().lower()
    if raw == "archive" or raw.startswith("confirm that "):
        return "archive"
    if raw == "keep" or raw.startswith("keep "):
        return "keep"
    return None


def repo_from_archive_block_id(block_id: Any) -> Optional[str]:
    """``owner/repo`` from ``stale_archive:owner/repo``, or None when it is not a repository name."""
    raw = str(block_id or "").strip()
    prefix = STALE_ARCHIVE_BLOCK_PREFIX
    if not raw.startswith(prefix):
        return None
    return valid_repo_full_name(raw[len(prefix):])


def record_archive_decision(
    full_name: str,
    decision: str,
    *,
    github_login: str,
    slack_user_id: Optional[str],
) -> Dict[str, Any]:
    """Store one person's answer for a stale repository. The latest answer wins."""
    name = valid_repo_full_name(full_name)
    if not name:
        raise ValueError(f"'{full_name}' is not a repository name")
    if decision not in ARCHIVE_DECISIONS:
        raise ValueError("decision must be 'archive' or 'keep'")
    record = {
        "full_name": name,
        "decision": decision,
        "decided_by_github_login": github_login,
        "decided_by_slack_user_id": slack_user_id or "",
        "decided_at": now_iso(),
    }
    stale_repo_archive_store.patch({name.lower(): record})
    return record


def pending_archive_confirmations() -> List[Dict[str, Any]]:
    """Confirmed "archive" answers not yet seen archived on GitHub, oldest first."""
    rows = [
        record
        for record in load_archive_decisions().values()
        if record.get("decision") == "archive"
        and not record.get("archived_on_github_at")
        and valid_repo_full_name(record.get("full_name"))
    ]
    rows.sort(key=lambda record: str(record.get("decided_at") or ""))
    return rows


def mark_archived_on_github(full_names: List[str]) -> None:
    """Stamp confirmations whose repository is now archived on GitHub.

    The confirmation itself is kept (who confirmed and when), so it is not checked again, and the
    repository is dropped from the stale report the same way the next stale refresh would drop it.
    A new answer from the stale alert replaces the record and clears the stamp.
    """
    wanted = {str(name).strip().lower() for name in full_names or [] if str(name).strip()}
    if not wanted:
        return
    stamp = now_iso()

    def stamp_decisions(current: Dict[str, Any]) -> Dict[str, Any]:
        out = dict(current)
        for key in wanted:
            record = out.get(key)
            if isinstance(record, dict) and record.get("decision") == "archive":
                out[key] = {**record, "archived_on_github_at": stamp}
        return out

    def drop_rows(current: Dict[str, Any]) -> Dict[str, Any]:
        orgs = current.get("orgs")
        if not isinstance(orgs, list):
            return current
        kept = []
        for entry in orgs:
            if isinstance(entry, dict) and isinstance(entry.get("repos"), list):
                entry = {
                    **entry,
                    "repos": [
                        repo
                        for repo in entry["repos"]
                        if not (
                            isinstance(repo, dict)
                            and str(repo.get("full_name") or "").strip().lower() in wanted
                        )
                    ],
                }
            kept.append(entry)
        return {**current, "orgs": kept}

    stale_repo_archive_store.update(stamp_decisions)
    stale_repos_store.update(drop_rows)


def patch_report(updates: Dict[str, Any]) -> Dict[str, Any]:
    return stale_repos_store.patch(updates)


def previous_alert_counts(previous_doc: Dict[str, Any]) -> Dict[str, Dict[str, int]]:
    """Alert counts already stored on the last stale report, keyed by full name.

    A scheduled scan does not refetch GitHub alerts. Stale repos usually sit outside
    the security-scan cap, so stored scan results are empty for them. Reusing these
    counts keeps the last live badges instead of writing zeros.
    """
    counts: Dict[str, Dict[str, int]] = {}
    raw_orgs = previous_doc.get("orgs") if isinstance(previous_doc, dict) else None
    if not isinstance(raw_orgs, list):
        return counts
    for entry in raw_orgs:
        if not isinstance(entry, dict):
            continue
        repos = entry.get("repos")
        if not isinstance(repos, list):
            continue
        for repo in repos:
            if not isinstance(repo, dict):
                continue
            name = str(repo.get("full_name") or "").strip().lower()
            if "/" not in name:
                continue
            counts[name] = {
                "dependabot": int(repo.get("open_dependabot") or 0),
                "secret_scanning": int(repo.get("open_secret_scanning") or 0),
                "code_scanning": int(repo.get("open_code_scanning") or 0),
            }
    return counts


def merge_kind_counts(
    base: Dict[str, Dict[str, int]],
    incoming: Dict[str, Dict[str, int]],
    kinds: List[str],
) -> None:
    """Copy only ``kinds`` from GitHub onto ``base``. Unfetched kinds keep stored scan counts."""
    for name, bucket in incoming.items():
        dest = base.setdefault(name, empty_issue_counts())
        for kind in kinds:
            dest[kind] = int(bucket.get(kind) or 0)


def classify_listings(
    orgs: List[str],
    listings: Dict[str, Union[List[Dict[str, Any]], BaseException]],
    *,
    inactive_days: int,
    issue_counts: Dict[str, Dict[str, int]],
    previous_doc: Dict[str, Any],
    now: datetime,
) -> List[Dict[str, Any]]:
    """Classify each org. A failed listing keeps that org's previously stored rows."""
    previous_by_org: Dict[str, Dict[str, Any]] = {}
    raw_orgs = previous_doc.get("orgs")
    if isinstance(raw_orgs, list):
        for entry in raw_orgs:
            if isinstance(entry, dict) and entry.get("org"):
                previous_by_org[str(entry["org"]).strip().lower()] = entry

    new_orgs: List[Dict[str, Any]] = []
    for org in orgs:
        listing = listings.get(org)
        previous = previous_by_org.get(org.strip().lower()) or {}
        if isinstance(listing, BaseException):
            new_orgs.append(
                {
                    "org": org,
                    "error": str(listing),
                    "repos": previous.get("repos") if isinstance(previous.get("repos"), list) else [],
                }
            )
            continue
        gh_repos = listing if isinstance(listing, list) else []
        rows = classify_org_repos(gh_repos, inactive_days, issue_counts, now)
        _carry_historical_owner_logins(
            rows,
            previous,
            previous_doc.get("historical_owner_logins") if isinstance(previous_doc, dict) else None,
        )
        new_orgs.append(
            {
                "org": org,
                "error": None,
                "repos": rows,
            }
        )
    return new_orgs


def accumulate_repo_alert_counts(
    counts: Dict[str, Dict[str, int]],
    full_names: List[str],
    kind: str,
) -> None:
    """Add one open alert of ``kind`` for each repository full name (duplicates count)."""
    if kind not in ("dependabot", "secret_scanning", "code_scanning"):
        return
    for raw in full_names:
        key = str(raw or "").strip().lower()
        if "/" not in key:
            continue
        bucket = counts.setdefault(key, empty_issue_counts())
        bucket[kind] += 1


def open_security_counts_by_full_name() -> Dict[str, Dict[str, int]]:
    """Open Dependabot, secret, and code-scanning counts keyed by repo full name.

    Returns an empty map when issue storage cannot be read. Stale detection still runs.
    """
    try:
        repos = repositories_store.get_all()
        issues = security_issues_store.find_many(status="open")
    except Exception:
        logger.warning("Open security counts unavailable from storage; using GitHub alerts instead")
        return {}
    id_to_name: Dict[str, str] = {}
    for repo in repos:
        repo_id = repo.get("id")
        full_name = str(repo.get("full_name") or "").strip().lower()
        if repo_id and full_name:
            id_to_name[str(repo_id)] = full_name

    counts: Dict[str, Dict[str, int]] = {}
    for issue in issues:
        full_name = id_to_name.get(str(issue.get("repository_id") or ""))
        if not full_name:
            continue
        kind = issue.get("type")
        if kind not in ("dependabot", "secret_scanning", "code_scanning"):
            continue
        bucket = counts.setdefault(
            full_name,
            {"dependabot": 0, "secret_scanning": 0, "code_scanning": 0},
        )
        bucket[kind] += 1
    return counts


def _dm_sent_at(value: Any) -> str:
    raw = str(value or "").strip()
    if 16 <= len(raw) <= 40 and " " not in raw and "T" in raw:
        return raw
    return now_iso()


def _dm_identity(slack_user_id: str, cache: Dict[str, Tuple[str, str]]) -> Tuple[str, str]:
    """GitHub login and Slack display name for a member id. Empty strings when unmapped."""
    if slack_user_id in cache:
        return cache[slack_user_id]
    login = ""
    slack_name = ""
    try:
        rec = maintainer_slack_mappings_store.find_one(slack_user_id=slack_user_id)
    except Exception:
        logger.warning("Could not read the maintainer Slack mapping for a DM log entry", exc_info=True)
        cache[slack_user_id] = ("", "")
        return "", ""
    if isinstance(rec, dict):
        raw_login = str(rec.get("github_login") or "").strip()
        if _GITHUB_LOGIN.match(raw_login):
            login = raw_login
        raw_name = str(rec.get("slack_display_name") or rec.get("slack_username") or "").strip()
        slack_name = "".join(ch for ch in raw_name if ch.isprintable() and ch not in "\r\n")[:80]
    cache[slack_user_id] = (login, slack_name)
    return login, slack_name


def _prepare_dm_event(raw: Dict[str, Any], identities: Dict[str, Tuple[str, str]]) -> Optional[Dict[str, Any]]:
    name = valid_repo_full_name(raw.get("full_name"))
    kind = str(raw.get("kind") or "").strip()
    slack_user_id = str(raw.get("slack_user_id") or "").strip()
    status = str(raw.get("status") or "").strip()
    if name is None or kind not in DM_LOG_KINDS or status not in ("success", "failure"):
        return None
    if not _SLACK_MEMBER_ID.match(slack_user_id):
        return None
    login, slack_name = _dm_identity(slack_user_id, identities)
    run_id = str(raw.get("run_id") or "").strip()
    if len(run_id) > 80 or any(ch in run_id for ch in "\r\n"):
        run_id = ""
    return {
        "full_name": name,
        "kind": kind,
        "slack_user_id": slack_user_id,
        "github_login": login,
        "slack_name": slack_name,
        "sent_at": _dm_sent_at(raw.get("sent_at")),
        "status": status,
        "run_id": run_id,
    }


def _dm_event_key(event: Dict[str, Any]) -> str:
    return "|".join(
        (
            str(event["full_name"]).lower(),
            str(event["sent_at"]),
            str(event["slack_user_id"]),
            str(event["kind"]),
        )
    )


def _cap_dm_log(doc: Dict[str, Any]) -> Dict[str, Any]:
    """Keep the newest ``DM_LOG_PER_REPO_CAP`` events for each repository."""
    grouped: Dict[str, List[Tuple[str, Dict[str, Any]]]] = {}
    for key, event in doc.items():
        if not isinstance(event, dict):
            continue
        name = valid_repo_full_name(event.get("full_name"))
        if name is None:
            continue
        grouped.setdefault(name.lower(), []).append((str(key), event))
    kept: Dict[str, Any] = {}
    for items in grouped.values():
        items.sort(key=lambda pair: (str(pair[1].get("sent_at") or ""), pair[0]))
        for key, event in items[-DM_LOG_PER_REPO_CAP:]:
            kept[key] = event
    return kept


def _merge_dm_log(current: Any, records: List[Dict[str, Any]]) -> Dict[str, Any]:
    merged = dict(current) if isinstance(current, dict) else {}
    for record in records:
        merged[_dm_event_key(record)] = record
    return _cap_dm_log(merged)


def append_dm_log(events: List[Dict[str, Any]]) -> None:
    """Append archive-question DM attempts. A storage failure is logged and does not raise.

    Only ``stale_archive`` events are kept. Each one is its own key
    (``owner/repo|sent_at|slack_user_id|kind``). The newest 50 events per repository are
    kept, so the document stays bounded by repositories that were actually asked. Names
    are copied from the maintainer Slack mapping at send time. Callers should pass one
    person's whole scan in a single call: this reads and rewrites the document.
    """
    if not events:
        return
    identities: Dict[str, Tuple[str, str]] = {}
    records = [
        prepared
        for raw in events
        if isinstance(raw, dict)
        for prepared in (_prepare_dm_event(raw, identities),)
        if prepared is not None
    ]
    if not records:
        return
    try:
        stale_repo_dm_log_store.update(lambda current: _merge_dm_log(current, records))
    except Exception:
        logger.exception("Could not append the stale-repo DM log")


def load_dm_history() -> Dict[str, List[Dict[str, Any]]]:
    """DM attempts keyed by lowercased ``owner/repo``, newest first.

    Empty when the log cannot be read. The stored stale report is not involved.
    """
    try:
        raw = stale_repo_dm_log_store.get()
    except Exception:
        logger.warning("Could not read the stale-repo DM log", exc_info=True)
        return {}
    if not isinstance(raw, dict):
        return {}
    grouped: Dict[str, List[Dict[str, Any]]] = {}
    for event in raw.values():
        if not isinstance(event, dict):
            continue
        name = valid_repo_full_name(event.get("full_name"))
        kind = event.get("kind")
        status = event.get("status")
        slack_user_id = str(event.get("slack_user_id") or "").strip()
        if (
            name is None
            or kind not in DM_LOG_KINDS
            or status not in ("success", "failure")
            or not _SLACK_MEMBER_ID.match(slack_user_id)
        ):
            continue
        grouped.setdefault(name.lower(), []).append(
            {
                "kind": kind,
                "slack_user_id": slack_user_id,
                "github_login": str(event.get("github_login") or ""),
                "slack_name": str(event.get("slack_name") or ""),
                "sent_at": str(event.get("sent_at") or ""),
                "status": status,
                "run_id": str(event.get("run_id") or ""),
            }
        )
    for events in grouped.values():
        events.sort(key=lambda event: event["sent_at"], reverse=True)
        del events[DM_LOG_PER_REPO_CAP:]
    return grouped


def _nonempty_logins(raw: Any) -> List[str]:
    """Stripped logins, first occurrence kept, original order preserved."""
    if not isinstance(raw, list):
        return []
    logins: List[str] = []
    seen: Set[str] = set()
    for item in raw:
        login = str(item).strip()
        key = login.lower()
        if not login or key in seen:
            continue
        seen.add(key)
        logins.append(login)
    return logins


def _slack_names_by_github_login() -> Dict[str, str]:
    """Slack display name, else username, keyed by ``github_login_normalized``.

    A missing or blank Slack name is omitted so the caller can fall back to the GitHub login.
    Inactive mappings stay, because this label names a maintainer and does not send a mention.
    """
    found: Dict[str, str] = {}
    try:
        rows = maintainer_slack_mappings_store.get_all()
    except Exception:
        logger.warning("Could not read maintainer Slack mappings for the stale report", exc_info=True)
        return found
    for rec in rows:
        if not isinstance(rec, dict):
            continue
        key = str(rec.get("github_login_normalized") or "").strip().lower()
        if not key or key in found:
            continue
        name = str(rec.get("slack_display_name") or "").strip() or str(
            rec.get("slack_username") or ""
        ).strip()
        if name:
            found[key] = name
    return found


def _person_label(login: str, slack_names: Dict[str, str], *, past_contributor: bool) -> Dict[str, Any]:
    """Slack display name, else username, else the GitHub login."""
    return {
        "name": slack_names.get(login.lower()) or login,
        "past_contributor": past_contributor,
    }


def _maintainer_labels_for_repo(
    repo: Dict[str, Any],
    stored: Optional[dict],
    slack_names: Dict[str, str],
) -> List[Dict[str, Any]]:
    """Recorded maintainers, or saved all-time contributors marked as past contributors.

    ``slack_mention_ignore_logins`` is not applied. Muting silences a Slack mention and this
    column does not send one, so a muted maintainer still appears.
    """
    logins = _nonempty_logins((stored or {}).get("maintainer_display_logins"))
    if logins:
        return [_person_label(login, slack_names, past_contributor=False) for login in logins]
    return [
        _person_label(login, slack_names, past_contributor=True)
        for login in _nonempty_logins(repo.get("historical_owner_logins"))
    ]


def report_view(doc: Any) -> Dict[str, Any]:
    """API shape for the admin dashboard and stale table.

    Archive answers, DM history, and maintainer labels are joined here and are not written
    back into the stored report.
    """
    stored = doc if isinstance(doc, dict) else {}
    decisions = load_archive_decisions()
    dm_history = load_dm_history()
    stored_by_name = _stored_repos_by_name()
    slack_names = _slack_names_by_github_login()
    orgs_out: List[Dict[str, Any]] = []
    total = 0
    raw_orgs = stored.get("orgs")
    if isinstance(raw_orgs, list):
        for entry in raw_orgs:
            if not isinstance(entry, dict):
                continue
            repos = entry.get("repos") if isinstance(entry.get("repos"), list) else []
            clean_repos = []
            for repo in repos:
                if not isinstance(repo, dict) or not repo.get("full_name"):
                    continue
                row = dict(repo)
                repo_key = str(repo.get("full_name") or "").strip().lower()
                decision = decisions.get(repo_key)
                status = archive_status(decision)
                row["archive_status"] = status
                if isinstance(decision, dict) and status != "pending":
                    row["archive_decided_by"] = decision.get("decided_by_github_login") or None
                    row["archive_decided_at"] = decision.get("decided_at")
                else:
                    row["archive_decided_by"] = None
                    row["archive_decided_at"] = None
                row["dm_history"] = list(dm_history.get(repo_key) or [])
                row["maintainer_labels"] = _maintainer_labels_for_repo(
                    repo, stored_by_name.get(repo_key), slack_names
                )
                clean_repos.append(row)
            total += len(clean_repos)
            orgs_out.append(
                {
                    "org": entry.get("org"),
                    "error": entry.get("error"),
                    "repos": clean_repos,
                }
            )
    return {
        "inactive_days": coerce_inactive_days(stored.get("inactive_days")),
        "generated_at": stored.get("generated_at"),
        "total": total,
        "orgs": orgs_out,
    }


def _slack_escape(text: str) -> str:
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _historical_owners_from_previous(previous: Dict[str, Any]) -> Dict[str, List[str]]:
    """Owner logins already saved on the last report, keyed by ``owner/repo``."""
    found: Dict[str, List[str]] = {}
    repos = previous.get("repos") if isinstance(previous.get("repos"), list) else []
    for repo in repos:
        if not isinstance(repo, dict):
            continue
        name = str(repo.get("full_name") or "").strip().lower()
        raw = repo.get("historical_owner_logins")
        if not name or not isinstance(raw, list):
            continue
        logins = [str(login).strip() for login in raw if str(login).strip()]
        if logins:
            found[name] = logins
    return found


def _owner_logins(raw: Any) -> List[str]:
    if not isinstance(raw, list):
        return []
    return [str(login).strip() for login in raw if str(login).strip()]


def _carry_historical_owner_logins(
    rows: List[Dict[str, Any]],
    previous: Dict[str, Any],
    document_owners: Any = None,
) -> None:
    """Keep saved old-repo owners across a rescan that does not look them up again.

    Owners live on the report beside ``orgs``, so a scan that rewrites the repository
    list does not have to be the writer that saves them.
    """
    saved = _historical_owners_from_previous(previous)
    if isinstance(document_owners, dict):
        for name, raw in document_owners.items():
            key = str(name or "").strip().lower()
            logins = _owner_logins(raw)
            if key and logins and key not in saved:
                saved[key] = logins
    if not saved:
        return
    for row in rows:
        key = str(row.get("full_name") or "").strip().lower()
        owners = saved.get(key)
        if owners and not row.get("historical_owner_logins"):
            row["historical_owner_logins"] = list(owners)


def _stored_repos_by_name() -> Dict[str, dict]:
    """Stored repository rows keyed by lowercased ``owner/repo``. Empty when the store cannot be read."""
    found: Dict[str, dict] = {}
    try:
        repos = repositories_store.get_all()
    except Exception:
        logger.warning("Could not read repositories for stale-repo mentions", exc_info=True)
        return found
    for repo in repos:
        if not isinstance(repo, dict):
            continue
        name = str(repo.get("full_name") or "").strip().lower()
        if name:
            found[name] = repo
    return found


def _slack_repo_line(repo: Dict[str, Any], stored: Optional[dict] = None) -> str:
    full_name = _slack_escape(str(repo.get("full_name") or ""))
    url = str(repo.get("html_url") or "")
    label = f"<{url}|{full_name}>" if url.startswith("https://github.com/") else full_name
    days = int(repo.get("days_inactive") or 0)
    security = int(repo.get("open_security_issues") or 0)
    line = f"• {label} — {days} days since last push"
    if security > 0:
        noun = "issue" if security == 1 else "issues"
        line += f" — {security} open security {noun}"
    if stored:
        from services.maintainer_slack_mentions import slack_maintainer_mentions_for_repo

        mentions = slack_maintainer_mentions_for_repo(stored).strip()
        if mentions:
            line += f" — {mentions}"
    return line


def _contact_is_mapped(contact: Optional[dict]) -> bool:
    if not contact:
        return False
    from services.maintainer_slack_mentions import slack_maintainer_mentions_for_repo

    return bool(slack_maintainer_mentions_for_repo(contact).strip())


def _is_historical_owner_contact(contact: Optional[dict]) -> bool:
    """True for a contributor filled in because the repository has no mapped maintainer.

    They can be named on the channel list. They are not a recorded maintainer, so the
    scan DM does not ask them to archive the repository.
    """
    return isinstance(contact, dict) and bool(contact.get("historical_owner_only"))


def _contact_role(contact: Optional[dict]) -> str:
    """``maintainer``, ``heads_up``, or ``none`` for how a stale line may name someone."""
    if _is_historical_owner_contact(contact) and _contact_is_mapped(contact):
        return "heads_up"
    if _contact_is_mapped(contact):
        return "maintainer"
    return "none"


def channel_fallback_text(
    org: str,
    inactive_days: int,
    repos: List[Dict[str, Any]],
    contacts_by_name: Dict[str, dict],
) -> str:
    """Plain-text channel summary. The DM sentence is only there when a line names someone."""
    text = (
        f"Stale repositories in {org}: {len(repos)} with no push for more than "
        f"{inactive_days} days."
    )
    roles = {
        _contact_role(contacts_by_name.get(str(repo.get("full_name") or "").strip().lower()))
        for repo in repos
        if isinstance(repo, dict)
    }
    if "maintainer" in roles and "heads_up" in roles:
        text += (
            " Named maintainers will be asked in their Dependonme scan DM. "
            "Other people named are listed here only."
        )
    elif "maintainer" in roles:
        text += " Named maintainers will be asked in their Dependonme scan DM."
    elif "heads_up" in roles:
        text += " Other people named are listed here only."
    return text


def slack_blocks_for_org(
    org: str,
    inactive_days: int,
    repos: List[Dict[str, Any]],
    contacts_by_name: Optional[Dict[str, dict]] = None,
) -> List[Dict[str, Any]]:
    """One channel alert. Each repo line mentions its mapped maintainers, same as an org-scan alert.

    Long lists are split so a section stays under Slack's text cap.
    ``contacts_by_name`` supplies the people to name, including old-repo owners resolved for
    this post. Without it, the stored repository rows are used.
    """
    shown = repos[:200]
    hidden = max(0, len(repos) - len(shown))
    stored_by_name = contacts_by_name if contacts_by_name is not None else _stored_repos_by_name()
    lines = []
    named_maintainers = False
    named_owners = False
    for repo in shown:
        contact = stored_by_name.get(str(repo.get("full_name") or "").strip().lower())
        line = _slack_repo_line(repo, contact)
        role = _contact_role(contact)
        if role == "maintainer":
            named_maintainers = True
        elif role == "heads_up":
            named_owners = True
        else:
            line += " — no mapped maintainer, so no DM was sent"
        lines.append(line)
    intro = (
        f"*{len(repos)}* repositor"
        f"{'y has' if len(repos) == 1 else 'ies have'} had no push for more than "
        f"*{inactive_days}* days."
    )
    if named_maintainers and named_owners:
        intro += (
            " Mapped maintainers will be asked in their Dependonme scan DM. "
            "Other people named on a line are listed here only."
        )
    elif named_maintainers:
        intro += " People named on a line will be asked in their Dependonme scan DM."
    elif named_owners:
        intro += (
            " People named on a line are listed here only. "
            "Only a mapped maintainer or an admin can confirm."
        )
    blocks: List[Dict[str, Any]] = [
        {
            "type": "header",
            "text": {"type": "plain_text", "text": f"Stale repositories: {org}"[:150]},
        },
        {"type": "section", "text": {"type": "mrkdwn", "text": intro}},
    ]
    chunk: List[str] = []
    chunk_len = 0
    for line in lines:
        if len(blocks) >= _SLACK_MAX_BLOCKS:
            hidden += 1
            continue
        piece = line if len(line) <= 2900 else line[:2900]
        addition = len(piece) + (1 if chunk else 0)
        if chunk and (chunk_len + addition > 2900 or len(chunk) >= _SLACK_LINES_PER_BLOCK):
            blocks.append({"type": "section", "text": {"type": "mrkdwn", "text": "\n".join(chunk)}})
            chunk = []
            chunk_len = 0
        chunk.append(piece)
        chunk_len += len(piece) + (1 if chunk_len else 0)
    if chunk and len(blocks) < _SLACK_MAX_BLOCKS:
        blocks.append({"type": "section", "text": {"type": "mrkdwn", "text": "\n".join(chunk)}})
    elif chunk:
        hidden += len(chunk)
    if hidden:
        blocks.append(
            {
                "type": "context",
                "elements": [
                    {"type": "mrkdwn", "text": f"And {hidden} more stale repositories."}
                ],
            }
        )
    return blocks


def _archive_select() -> Optional[Dict[str, Any]]:
    """The archive menu. Values omit the repository name so they stay within Slack's limit.

    The name is on the block id. A value over 150 characters makes Slack reject the message,
    which used to drop every remaining part of the alert.
    """
    options = [
        ("archive", "🗄️ Yes, archive it"),
        ("keep", "📌 No, keep it"),
    ]
    if any(len(value) > _SLACK_OPTION_VALUE_MAX for value, _label in options):
        return None
    return {
        "type": "static_select",
        "action_id": STALE_ARCHIVE_SELECT_ACTION_ID,
        "placeholder": {"type": "plain_text", "text": "Archive this repo?", "emoji": False},
        "options": [
            {
                "text": {"type": "plain_text", "text": label, "emoji": True},
                "value": value,
            }
            for value, label in options
        ],
    }


def _archive_decision_note(decision: Optional[Dict[str, Any]]) -> str:
    status = archive_status(decision)
    if status == "pending" or not decision:
        return ""
    who_id = str(decision.get("decided_by_slack_user_id") or "").strip()
    who = f"<@{who_id}>" if re.match(r"^[UW][A-Z0-9]+$", who_id) else (
        _slack_escape(str(decision.get("decided_by_github_login") or "someone"))
    )
    if status == "archive":
        return f" — Confirmed to archive by {who}"
    return f" — 📌 kept active by {who}"


def contacts_for_stale_alert(orgs: List[Dict[str, Any]]) -> Dict[str, dict]:
    """Who a stale alert may name, keyed by ``owner/repo``.

    A stored maintainer list with a Slack mapping wins. Otherwise the old-repo owners saved
    on the stale row are used, so the channel line can still name the person who built a
    repository the security scan never visited. That contact is marked
    ``historical_owner_only``. They are listed on the channel post only: the scan DM is
    for recorded maintainers, because only a recorded maintainer or an admin can answer.
    """
    from services.maintainer_slack_mentions import slack_maintainer_slack_user_ids_for_repo

    stored_by_name = _stored_repos_by_name()
    contacts: Dict[str, dict] = {}
    for entry in orgs:
        if not isinstance(entry, dict):
            continue
        repos = entry.get("repos") if isinstance(entry.get("repos"), list) else []
        for repo in repos:
            if not isinstance(repo, dict):
                continue
            full_name = str(repo.get("full_name") or "").strip()
            key = full_name.lower()
            if not key:
                continue
            stored = stored_by_name.get(key)
            if stored and slack_maintainer_slack_user_ids_for_repo(stored):
                contacts[key] = stored
                continue
            owners = [
                str(login).strip()
                for login in (repo.get("historical_owner_logins") or [])
                if str(login).strip()
            ]
            if owners:
                contacts[key] = {
                    "full_name": full_name,
                    "maintainer_display_logins": owners,
                    "slack_mention_ignore_logins": list(
                        (stored or {}).get("slack_mention_ignore_logins") or []
                    ),
                    "historical_owner_only": True,
                }
            elif stored:
                contacts[key] = stored
    return contacts


def stale_repos_by_slack_user(
    orgs: List[Dict[str, Any]],
    contacts_by_name: Optional[Dict[str, dict]] = None,
) -> Dict[str, Dict[str, List[Dict[str, Any]]]]:
    """Mapped Slack member id, then org, then the stale repositories that person maintains.

    Same people the channel line names: ``maintainer_display_logins`` minus the Slack ignore
    list, and only mappings that still have a Slack member id. A repository with nobody
    mapped is listed in the channel and is not sent as a DM.
    """
    from services.maintainer_slack_mentions import slack_maintainer_slack_user_ids_for_repo

    stored_by_name = contacts_by_name if contacts_by_name is not None else _stored_repos_by_name()
    grouped: Dict[str, Dict[str, List[Dict[str, Any]]]] = {}
    for entry in orgs:
        if not isinstance(entry, dict) or entry.get("error"):
            continue
        org = str(entry.get("org") or "").strip()
        repos = entry.get("repos") if isinstance(entry.get("repos"), list) else []
        for repo in repos:
            if not isinstance(repo, dict):
                continue
            key = str(repo.get("full_name") or "").strip().lower()
            stored = stored_by_name.get(key)
            if not stored:
                continue
            for slack_user_id in slack_maintainer_slack_user_ids_for_repo(stored):
                grouped.setdefault(slack_user_id, {}).setdefault(org, []).append(repo)
    return grouped


def _archive_dm_audience(repos: List[Dict[str, Any]], contacts_by_name: Dict[str, dict]) -> str:
    """``heads_up``, ``mixed``, or ``maintainers`` for one person's repositories."""
    heads_up = False
    answerable = False
    for repo in repos:
        if not isinstance(repo, dict):
            continue
        contact = contacts_by_name.get(str(repo.get("full_name") or "").strip().lower())
        if _is_historical_owner_contact(contact):
            heads_up = True
        else:
            answerable = True
    if heads_up and not answerable:
        return "heads_up"
    if heads_up and answerable:
        return "mixed"
    return "maintainers"


def _archive_dm_closing(audience: str, *, include_menu: bool) -> str:
    """The sentence after the stale count. Heads-up lines have no menu."""
    if audience == "heads_up":
        return (
            " This is a heads-up. Only a mapped maintainer or an admin can confirm "
            "whether each one can be archived."
        )
    if include_menu and audience == "mixed":
        return (
            " Use *Archive this repo?* next to each repository you maintain. "
            "A line without that menu is a heads-up only."
        )
    if include_menu:
        return (
            " Maintainers, please use *Archive this repo?* next to each repository to confirm "
            "whether it can be archived or should stay active."
        )
    return " The archive menu is unavailable until the Slack app is connected."


def slack_archive_messages_for_org(
    org: str,
    inactive_days: int,
    repos: List[Dict[str, Any]],
    contacts_by_name: Optional[Dict[str, dict]] = None,
    *,
    include_menu: bool = True,
) -> List[Tuple[List[Dict[str, Any]], List[str]]]:
    """Archive rows for one org: ``(blocks, repository names)`` per Slack message.

    Each repository is its own section so its "Archive this repo?" menu sits beside it. Slack
    caps a message at 50 blocks, so long lists continue after 45 rows. The names are the
    repositories in that same message, in order, with a blank name left out. The security
    channel uses ``slack_blocks_for_org`` and does not include this menu. The menu is omitted
    when the Slack app worker is not configured, because nothing would handle the click. The
    scan plan does not pass old-repo contributors here. If one is passed, that line has no menu.
    """
    shown = repos[:_SLACK_ALERT_MAX_REPOS]
    hidden = max(0, len(repos) - len(shown))
    stored_by_name = contacts_by_name if contacts_by_name is not None else _stored_repos_by_name()
    decisions = load_archive_decisions()
    audience = _archive_dm_audience(shown, stored_by_name)
    intro = (
        f"*{len(repos)}* repositor"
        f"{'y has' if len(repos) == 1 else 'ies have'} had no push for more than "
        f"*{inactive_days}* days."
    )
    intro += _archive_dm_closing(audience, include_menu=include_menu)
    rows: List[Tuple[Dict[str, Any], str]] = []
    for repo in shown:
        name = str(repo.get("full_name") or "").strip()
        key = name.lower()
        contact = stored_by_name.get(key)
        decision = decisions.get(key)
        line = _slack_repo_line(repo, contact) + _archive_decision_note(decision)
        section: Dict[str, Any] = {
            "type": "section",
            "text": {"type": "mrkdwn", "text": line[:2900]},
        }
        block_id = f"{STALE_ARCHIVE_BLOCK_PREFIX}{name}"
        select = _archive_select()
        # A truncated block id would record the wrong repository. Skip the menu instead of
        # cutting the name, and never attach a select Slack would reject. Old-repo
        # contributors are not allowed to answer, so their line has no menu either.
        if (
            include_menu
            and not _is_historical_owner_contact(contact)
            and archive_status(decision) == "pending"
            and valid_repo_full_name(name)
            and select is not None
            and len(block_id) <= _SLACK_BLOCK_ID_MAX
        ):
            section["block_id"] = block_id
            section["accessory"] = select
        rows.append((section, name))

    header: List[Dict[str, Any]] = [
        {
            "type": "header",
            "text": {"type": "plain_text", "text": f"Stale repositories: {org}"[:150]},
        },
        {"type": "section", "text": {"type": "mrkdwn", "text": intro}},
    ]
    room = _SLACK_ARCHIVE_ROWS_PER_MESSAGE

    def _pack(
        pairs: List[Tuple[Dict[str, Any], str]],
        *,
        lead: List[Dict[str, Any]],
    ) -> Tuple[List[Dict[str, Any]], List[str]]:
        blocks = list(lead) + [section for section, _name in pairs]
        names = [repo_name for _section, repo_name in pairs if repo_name]
        return blocks, names

    messages: List[Tuple[List[Dict[str, Any]], List[str]]] = [
        _pack(rows[:room], lead=header)
    ]
    for start in range(room, len(rows), room):
        messages.append(_pack(rows[start:start + room], lead=[]))
    if hidden:
        blocks, names = messages[-1]
        blocks.append(
            {
                "type": "context",
                "elements": [
                    {"type": "mrkdwn", "text": f"And {hidden} more stale repositories."}
                ],
            }
        )
        messages[-1] = (blocks, names)
    return messages


def plan_stale_scan_dms(
    settings: Any,
    orgs: List[Dict[str, Any]],
    *,
    inactive_days: int,
    contacts_by_name: Optional[Dict[str, dict]] = None,
) -> Dict[str, Dict[str, Any]]:
    """Stale-repository lines for the security-scan DM, keyed by Slack member id.

    Nothing is sent here. The scan flush appends ``messages`` after that person's issue
    messages. Only recorded maintainers are included. An old-repo contributor is named on
    the channel list and is not asked, because they cannot answer. Every repository that
    is still unanswered is included, including ones a previous scan already asked about.

    With ``slack_org_scan_dm_test_user_id`` set, every row goes to that one member, the same
    redirect the issue messages use, so a test scan does not ask real maintainers.
    """
    contacts = contacts_for_stale_alert(orgs) if contacts_by_name is None else contacts_by_name
    include_menu = bool(str(getattr(settings, "slack_app_token", "") or "").strip())
    decisions = load_archive_decisions()
    grouped = stale_repos_by_slack_user(orgs, contacts)
    test_id = str(getattr(settings, "slack_org_scan_dm_test_user_id", "") or "").strip()
    if test_id:
        merged: Dict[str, List[Dict[str, Any]]] = {}
        seen: Set[str] = set()
        for by_org in grouped.values():
            for org, repos in by_org.items():
                for repo in repos:
                    key = str(repo.get("full_name") or "").strip().lower()
                    if key in seen:
                        continue
                    seen.add(key)
                    merged.setdefault(org, []).append(repo)
        grouped = {test_id: merged} if merged else {}
    plan: Dict[str, Dict[str, Any]] = {}
    for slack_user_id, by_org in grouped.items():
        messages: List[Tuple[str, List[Dict[str, Any]], List[str]]] = []
        repo_count = 0
        org_names: Set[str] = set()
        for org, repos in by_org.items():
            pending: List[Dict[str, Any]] = []
            for repo in repos:
                if not isinstance(repo, dict):
                    continue
                key = str(repo.get("full_name") or "").strip().lower()
                if archive_status(decisions.get(key)) != "pending":
                    continue
                # Historical owners are grouped with maintainers so the channel can name
                # them. The dropdown would refuse their click, so they are not asked here.
                if _is_historical_owner_contact(contacts.get(key)):
                    continue
                pending.append(repo)
            if not pending:
                continue
            block_messages = slack_archive_messages_for_org(
                org,
                inactive_days,
                pending,
                contacts,
                include_menu=include_menu,
            )
            text = (
                f"Stale repositories you maintain in {org}: {len(pending)} with no push for "
                f"more than {inactive_days} days."
            )
            text += _archive_dm_closing("maintainers", include_menu=include_menu)
            for index, (blocks, names) in enumerate(block_messages):
                messages.append((text if index == 0 else f"{text} (continued)", blocks, names))
            repo_count += len(pending)
            org_key = str(org or "").strip().lower()
            if org_key:
                org_names.add(org_key)
        if messages:
            plan[slack_user_id] = {
                "messages": messages,
                "repo_count": repo_count,
                "inactive_days": inactive_days,
                "orgs": org_names,
            }
    return plan


def load_stale_scan_dm_plan(settings: Any) -> Dict[str, Dict[str, Any]]:
    """Plan from the stored stale report. Empty until an admin has saved a day count."""
    try:
        doc = load_report()
    except Exception:
        logger.warning("Could not read the stale report for the scan DM", exc_info=True)
        return {}
    if not isinstance(doc, dict):
        return {}
    days = coerce_inactive_days(doc.get("inactive_days"))
    orgs = doc.get("orgs")
    if days is None or not isinstance(orgs, list):
        return {}
    return plan_stale_scan_dms(settings, orgs, inactive_days=days)


def scan_stale_only_greeting(
    slack_user_id: str,
    repo_count: int,
    inactive_days: int,
) -> Tuple[str, List[Dict[str, Any]]]:
    """Opening line when the scan DM has stale repositories and no open-issue repositories.

    People who already get the open-issue greeting do not get this. Their stale lines are
    appended under that greeting, which names the stale count itself.
    """
    noun = "repository" if repo_count == 1 else "repositories"
    verb = "has" if repo_count == 1 else "have"
    text = (
        f"Hi <@{slack_user_id}> — *{repo_count}* {noun} you maintain {verb} had no push "
        f"for more than *{inactive_days}* days. Please confirm below whether each can be archived."
    )
    return text, [{"type": "section", "text": {"type": "mrkdwn", "text": text}}]


class StaleRepoService:
    """Classify org listings and persist the report in ``stale_repos_store``."""

    def __init__(self, settings: Settings, github_service: Any, notification_service: Any = None):
        self.settings = settings
        self.github_service = github_service
        self.notification_service = notification_service

    def configured_orgs(self) -> List[str]:
        return [o.strip() for o in (self.settings.org_scan_github_orgs or []) if o and str(o).strip()]

    def saved_inactive_days(self) -> Optional[int]:
        doc = load_report()
        if not isinstance(doc, dict):
            return None
        return coerce_inactive_days(doc.get("inactive_days"))

    async def refresh_orgs(self, *, post_slack: bool) -> Dict[str, Any]:
        """Re-list every configured org from GitHub and rebuild the stored report."""
        inactive_days = self.saved_inactive_days()
        orgs = self.configured_orgs()
        if inactive_days is None:
            return report_view(load_report())
        listings: Dict[str, Union[List[Dict[str, Any]], BaseException]] = {}
        for org in orgs:
            try:
                token = await self.github_service.get_org_scan_token(org)
                listings[org] = await self.github_service.list_organization_repositories(org, token)
            except Exception as exc:
                logger.exception("Stale repo list failed for %s", org)
                listings[org] = exc
        return await self.apply_listings(
            orgs,
            listings,
            inactive_days=inactive_days,
            post_slack=post_slack,
            fetch_github_alerts=True,
        )

    async def apply_listings(
        self,
        orgs: List[str],
        listings: Dict[str, Union[List[Dict[str, Any]], BaseException]],
        *,
        inactive_days: Optional[int] = None,
        post_slack: bool,
        fetch_github_alerts: bool = True,
    ) -> Dict[str, Any]:
        """Classify listings already fetched by an org scan or by ``refresh_orgs``.

        A listing that failed keeps that org's previous stale rows and records the error.
        Org scan passes ``fetch_github_alerts=False`` so the scan lock does not wait on
        extra GitHub alert pagination. That path keeps each repo's counts from the
        previous report and patches only the rows, so a day-count save during the scan
        is not overwritten. Admin refresh fetches live alert counts and writes the
        full document.
        """
        explicit_days = inactive_days
        previous_doc = load_report()
        if not isinstance(previous_doc, dict):
            previous_doc = {}
        days = (
            explicit_days
            if explicit_days is not None
            else coerce_inactive_days(previous_doc.get("inactive_days"))
        )
        if days is None:
            return report_view(previous_doc)

        if fetch_github_alerts:
            issue_counts = open_security_counts_by_full_name()
            await self._merge_github_open_security_counts(orgs, listings, issue_counts)
        else:
            issue_counts = previous_alert_counts(previous_doc)
        now = datetime.now(timezone.utc)
        new_orgs = classify_listings(
            orgs,
            listings,
            inactive_days=days,
            issue_counts=issue_counts,
            previous_doc=previous_doc,
            now=now,
        )

        if explicit_days is None:
            latest = load_report()
            if not isinstance(latest, dict):
                latest = {}
            latest_days = coerce_inactive_days(latest.get("inactive_days"))
            if latest_days is not None and latest_days != days:
                days = latest_days
                new_orgs = classify_listings(
                    orgs,
                    listings,
                    inactive_days=days,
                    issue_counts=previous_alert_counts(latest),
                    previous_doc=latest,
                    now=now,
                )
        # The org scan passes fetch_github_alerts=False and holds its lock here, so it skips
        # the contributor lookup. The scan DM does not ask those contributors anyway.
        if fetch_github_alerts and self.github_service is not None:
            await self._resolve_old_repo_owners(new_orgs)
        if explicit_days is None:
            stored = patch_report({"generated_at": now_iso(), "orgs": new_orgs})
        else:
            stored = {
                "inactive_days": days,
                "generated_at": now_iso(),
                "orgs": new_orgs,
            }
            save_report(stored)
            # save_report replaces the document, which drops owner logins saved beside it.
            self._save_historical_owner_logins(new_orgs)
        if post_slack:
            await self._post_slack_alerts(days, new_orgs)
        return report_view(stored)

    async def _merge_github_open_security_counts(
        self,
        orgs: List[str],
        listings: Dict[str, Union[List[Dict[str, Any]], BaseException]],
        issue_counts: Dict[str, Dict[str, int]],
    ) -> None:
        """Overlay live GitHub counts for streams that succeeded, without zeroing the rest."""
        import asyncio

        eligible = [org for org in orgs if not isinstance(listings.get(org), BaseException)]
        if not eligible:
            return
        results = await asyncio.gather(
            *[self._github_open_security_counts_for_org(org) for org in eligible],
            return_exceptions=True,
        )
        for org, result in zip(eligible, results):
            if isinstance(result, BaseException):
                logger.warning("GitHub security counts failed for %s: %s", org, result)
                continue
            if not isinstance(result, tuple) or len(result) != 2:
                continue
            counts, kinds = result
            if isinstance(counts, dict) and kinds:
                merge_kind_counts(issue_counts, counts, list(kinds))

    async def _github_open_security_counts_for_org(
        self, org: str
    ) -> tuple[Dict[str, Dict[str, int]], List[str]]:
        token = await self.github_service.get_org_scan_token(org)
        dependabot = await self.github_service.list_org_open_alert_repos(
            org, token, "dependabot/alerts"
        )
        secret = await self.github_service.list_org_open_alert_repos(
            org, token, "secret-scanning/alerts"
        )
        code = await self.github_service.list_org_open_alert_repos(
            org, token, "code-scanning/alerts"
        )
        counts: Dict[str, Dict[str, int]] = {}
        kinds: List[str] = []
        if dependabot is not None:
            accumulate_repo_alert_counts(counts, dependabot, "dependabot")
            kinds.append("dependabot")
        if secret is not None:
            accumulate_repo_alert_counts(counts, secret, "secret_scanning")
            kinds.append("secret_scanning")
        if code is not None:
            accumulate_repo_alert_counts(counts, code, "code_scanning")
            kinds.append("code_scanning")
        return counts, kinds

    async def _post_slack_alerts(self, inactive_days: int, orgs: List[Dict[str, Any]]) -> None:
        notification = self.notification_service
        if notification is None:
            logger.info("Stale repo Slack skipped: notification service is not configured")
            return
        token, token_err = notification._resolve_slack_bot_token()
        if not token:
            logger.warning("Stale repo Slack skipped: bot token unavailable (%s)", token_err or "missing")
            return
        from services.org_scan_slack_digest import (
            org_scan_parent_thread,
            slack_org_scan_channel_for_org,
        )

        await self._resolve_old_repo_owners(orgs)
        contacts = contacts_for_stale_alert(orgs)

        for entry in orgs:
            if entry.get("error"):
                continue
            repos = entry.get("repos") if isinstance(entry.get("repos"), list) else []
            if not repos:
                continue
            org = str(entry.get("org") or "").strip()
            thread_channel, thread_ts = org_scan_parent_thread(self.settings, org)
            channel = thread_channel or slack_org_scan_channel_for_org(self.settings, org)
            if not channel:
                logger.info("Stale repo Slack skipped for %s: no channel configured", org)
                continue
            text = channel_fallback_text(org, inactive_days, repos, contacts)
            # The channel post is the list only. The archive question goes out later, in the
            # security-scan DM, so this post has no Archive this repo? menu.
            messages = [slack_blocks_for_org(org, inactive_days, repos, contacts)]
            reply_to = thread_ts
            for index, blocks in enumerate(messages):
                part_text = text if index == 0 else f"{text} (continued)"
                try:
                    ok, err, posted_ts, posted_channel = (
                        await notification.send_message_to_slack_channel_blocks(
                            token,
                            channel,
                            part_text,
                            blocks,
                            thread_ts=reply_to,
                        )
                    )
                except Exception:
                    logger.exception("Stale repo Slack post failed for %s", org)
                    continue
                if not ok:
                    logger.warning("Stale repo Slack post failed for %s: %s", org, err)
                    continue
                if reply_to is None and posted_ts:
                    reply_to = posted_ts
                    channel = posted_channel or channel
        # The archive question is not sent from here. Admin save and refresh only post the
        # channel list. The scheduled scan asks the question inside its maintainer DM.

    async def _resolve_old_repo_owners(self, orgs: List[Dict[str, Any]]) -> None:
        """Fill ``historical_owner_logins`` for stale repos the security scan never assigned.

        Those repositories have no recent commits, so the owner is GitHub's all-time
        contributor list. A failed lookup keeps whatever was already saved on the row.
        """
        import asyncio

        from services.maintainer_slack_mentions import slack_maintainer_slack_user_ids_for_repo
        from services.org_scan_service import _maintainer_display_logins_from_contributor_api

        if self.github_service is None:
            return
        stored_by_name = _stored_repos_by_name()
        excluded = {
            str(login).strip().lower()
            for login in (getattr(self.settings, "org_scan_excluded_github_logins", None) or [])
            if str(login).strip()
        }
        pending: List[tuple[str, Dict[str, Any], dict]] = []
        for entry in orgs:
            if not isinstance(entry, dict) or entry.get("error"):
                continue
            org = str(entry.get("org") or "").strip()
            repos = entry.get("repos") if isinstance(entry.get("repos"), list) else []
            for repo in repos:
                if not isinstance(repo, dict):
                    continue
                full_name = valid_repo_full_name(repo.get("full_name"))
                if not full_name or not org:
                    continue
                stored = stored_by_name.get(full_name.lower()) or {}
                if slack_maintainer_slack_user_ids_for_repo(stored):
                    continue
                if _owner_logins(repo.get("historical_owner_logins")):
                    continue
                pending.append((org, repo, stored))
        if not pending:
            return

        tokens: Dict[str, str] = {}
        for org, _repo, _stored in pending:
            if org in tokens:
                continue
            try:
                tokens[org] = await self.github_service.get_org_scan_token(org)
            except Exception:
                logger.warning("Stale repo owner lookup has no GitHub token for %s", org, exc_info=True)
                tokens[org] = ""

        limit = asyncio.Semaphore(4)

        async def _one(org: str, repo: Dict[str, Any], stored: dict) -> None:
            full_name = str(repo.get("full_name") or "")
            owner, _, name = full_name.partition("/")
            token = tokens.get(org) or ""
            if not token:
                return
            opt_outs = {
                str(login).strip().lower()
                for login in (stored.get("maintainer_opt_out_logins") or [])
                if str(login).strip()
            }
            async with limit:
                try:
                    fetched = await self.github_service.list_repo_all_time_contributor_logins(
                        owner, name, token, limit=10
                    )
                except Exception:
                    logger.warning("Stale repo owner lookup failed for %s", full_name, exc_info=True)
                    return
            display = _maintainer_display_logins_from_contributor_api(
                fetched, excluded | opt_outs, max_display=3
            )
            if display:
                repo["historical_owner_logins"] = display

        await asyncio.gather(*[_one(org, repo, stored) for org, repo, stored in pending])
        self._save_historical_owner_logins(orgs)

    def _save_historical_owner_logins(self, orgs: List[Dict[str, Any]]) -> None:
        """Save resolved owners next to the repository list, not inside it.

        An org scan rewrites ``orgs`` while this alert is posting. Replacing that list
        from a copy read a moment earlier would drop the scan's rows. This writes only
        the ``historical_owner_logins`` field.
        """
        owners_by_name: Dict[str, List[str]] = {}
        for entry in orgs:
            if not isinstance(entry, dict):
                continue
            repos = entry.get("repos") if isinstance(entry.get("repos"), list) else []
            for repo in repos:
                if not isinstance(repo, dict):
                    continue
                name = str(repo.get("full_name") or "").strip().lower()
                owners = _owner_logins(repo.get("historical_owner_logins"))
                if name and owners:
                    owners_by_name[name] = owners
        if not owners_by_name:
            return
        try:
            doc = load_report()
        except Exception:
            logger.warning("Could not read the stale report to save old-repo owners", exc_info=True)
            return
        existing = doc.get("historical_owner_logins") if isinstance(doc, dict) else None
        merged: Dict[str, List[str]] = {}
        if isinstance(existing, dict):
            for name, raw in existing.items():
                key = str(name or "").strip().lower()
                logins = _owner_logins(raw)
                if key and logins:
                    merged[key] = logins
        merged.update(owners_by_name)
        if merged == existing:
            return
        try:
            patch_report({"historical_owner_logins": merged})
        except Exception:
            logger.warning("Could not save old-repo owners on the stale report", exc_info=True)
