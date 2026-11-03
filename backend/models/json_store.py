"""JSON file-based storage system using Google Cloud Storage."""

import json
import os
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional, TypeVar, Generic
from threading import Lock
from dataclasses import dataclass, field, asdict

# Import GCS client
from google.cloud import storage
from google.cloud.exceptions import NotFound
from config import get_settings

# Thread lock for file operations
_file_locks: dict[str, Lock] = {}

# Initialize GCS client and bucket (lazy initialization)
_gcs_client: Optional[storage.Client] = None
_gcs_bucket: Optional[storage.Bucket] = None


def _get_gcs_bucket() -> storage.Bucket:
    """Get or create GCS bucket instance."""
    import logging
    logger = logging.getLogger(__name__)

    global _gcs_client, _gcs_bucket

    if _gcs_bucket is None:
        settings = get_settings()
        if not settings.gcs_bucket_name:
            raise ValueError("GCS_BUCKET_NAME environment variable is required")

        _gcs_client = storage.Client()
        bucket_name = settings.gcs_bucket_name
        try:
            _gcs_bucket = _gcs_client.bucket(bucket_name)
            logger.debug(f"GCS bucket '{bucket_name}' initialized")
        except ValueError as e:
            logger.error(f"Invalid GCS bucket name '{bucket_name}': {str(e)}")
            raise ValueError(
                f"Invalid GCS bucket name '{bucket_name}': {str(e)}. "
                f"Bucket names must start and end with a letter or number, "
                f"be 3-63 characters long, and contain only letters, numbers, hyphens, and underscores."
            ) from e

    return _gcs_bucket


def _get_lock(filename: str) -> Lock:
    """Get or create a lock for a specific file."""
    if filename not in _file_locks:
        _file_locks[filename] = Lock()
    return _file_locks[filename]


def generate_id() -> str:
    """Generate a unique ID."""
    return str(uuid.uuid4())


def now_iso() -> str:
    """Get current timestamp as ISO string."""
    return datetime.utcnow().isoformat()


# =============================================================================
# Data Classes (replacing SQLAlchemy models)
# =============================================================================

@dataclass
class User:
    """User data model."""
    id: str = field(default_factory=generate_id)
    github_id: int = 0
    github_username: str = ""
    email: Optional[str] = None
    avatar_url: Optional[str] = None
    name: Optional[str] = None
    github_access_token: Optional[str] = None  # Encrypted
    github_refresh_token: Optional[str] = None  # Encrypted
    slack_user_id: Optional[str] = None
    slack_access_token: Optional[str] = None  # Encrypted
    # Admin-assigned temporary Slack mapping (used only when user hasn't self-integrated)
    slack_user_id_mapped: Optional[str] = None
    slack_username_mapped: Optional[str] = None
    slack_display_name_mapped: Optional[str] = None
    slack_image_mapped: Optional[str] = None
    created_at: str = field(default_factory=now_iso)
    updated_at: str = field(default_factory=now_iso)


@dataclass
class Repository:
    """Repository data model."""
    id: str = field(default_factory=generate_id)
    github_id: int = 0
    owner: str = ""
    name: str = ""
    full_name: str = ""
    private: bool = False
    default_branch: str = "main"
    user_id: str = ""
    created_at: str = field(default_factory=now_iso)


@dataclass
class Subscription:
    """Subscription data model."""
    id: str = field(default_factory=generate_id)
    user_id: str = ""
    repository_id: str = ""
    frequency: str = "daily"  # daily, weekly, monthly
    enabled: bool = True
    schedule_hour: int = 9  # Hour of day to run scan (0-23, UTC)
    schedule_day_of_week: Optional[int] = None  # Day of week for weekly scans (0=Monday, 6=Sunday)
    schedule_day_of_month: Optional[int] = None  # Day of month for monthly scans (1-31)
    last_scan_at: Optional[str] = None
    next_scan_at: Optional[str] = None
    created_at: str = field(default_factory=now_iso)
    updated_at: str = field(default_factory=now_iso)


@dataclass
class SecurityIssue:
    """Security issue data model."""
    id: str = field(default_factory=generate_id)
    repository_id: str = ""
    github_alert_number: int = 0
    type: str = "dependabot"  # dependabot, secret_scanning, code_scanning
    severity: str = "medium"  # critical, high, medium, low
    title: str = ""
    description: Optional[str] = None
    cve_id: Optional[str] = None
    package_name: Optional[str] = None
    vulnerable_version: Optional[str] = None
    patched_version: Optional[str] = None
    file_path: Optional[str] = None
    line_number: Optional[int] = None
    status: str = "open"  # open, dismissed, fixed, in_progress
    dismissed_reason: Optional[str] = None
    dismissed_at: Optional[str] = None
    created_at: str = field(default_factory=now_iso)
    updated_at: str = field(default_factory=now_iso)


@dataclass
class FixSuggestion:
    """Fix suggestion data model. One shared record per issue, visible to all subscribers."""
    id: str = field(default_factory=generate_id)
    issue_id: str = ""
    original_content: Optional[str] = None
    fixed_content: Optional[str] = None
    diff: Optional[str] = None
    explanation: Optional[str] = None
    category: Optional[str] = None
    requires_review: bool = True
    commit_sha: Optional[str] = None
    commit_url: Optional[str] = None
    created_at: str = field(default_factory=now_iso)


@dataclass
class AuditLog:
    """Audit log data model."""
    id: str = field(default_factory=generate_id)
    user_id: str = ""
    action: str = ""
    resource_type: str = ""
    resource_id: Optional[str] = None
    metadata: Optional[dict] = None
    created_at: str = field(default_factory=now_iso)


@dataclass
class BulkFixSuggestion:
    """Bulk fix suggestion data model - one shared record per repository, visible to all subscribers."""
    id: str = field(default_factory=generate_id)
    repository_id: str = ""
    status: str = "idle"  # idle, generating, ready, pr_creating, pr_created, error
    fixes: Optional[dict] = None  # {file_path: fixed_content}
    summary: Optional[str] = None
    stats: Optional[dict] = None  # {total, critical, high, medium, low}
    pr_url: Optional[str] = None
    pr_number: Optional[int] = None
    error_message: Optional[str] = None  # Error details when status is "error"
    created_at: str = field(default_factory=now_iso)
    updated_at: str = field(default_factory=now_iso)


# =============================================================================
# JSON Store Class
# =============================================================================

class StorageReadError(RuntimeError):
    """A stored collection could not be read.

    Raised instead of returning an empty list, because the two are not the same thing and the
    difference is destructive: every mutation is a read-modify-write, so treating an unreadable
    blob as "empty" made the next write replace the whole collection with a single record. A read
    that fails must stop the operation, not silently rewrite history.
    """


class JSONStore:
    """Simple JSON file-based data store using Google Cloud Storage with in-memory caching.

    Writes use GCS generation preconditions: a mutation reads the blob with its generation and
    uploads with ``if_generation_match``, so a write built on a stale copy is rejected by the
    server and retried against fresh data rather than clobbering a concurrent change. The
    in-process lock alone could not do that — it does not span uvicorn workers or the scan worker.
    """

    # How many times a mutation re-reads and re-applies after losing a generation race.
    _MUTATE_ATTEMPTS = 5

    def __init__(self, filename: str, cache_ttl: int = 120):
        self.blob_name = f"data/{filename}.json"
        self.lock = _get_lock(filename)
        # In-memory cache
        self._cache = None
        self._cache_time = None
        self._cache_ttl = cache_ttl  # Cache TTL in seconds (default 120s)
        # Don't call _ensure_file() here - do it lazily on first access
    
    def _read_data(self, require_lock: bool = True) -> list[dict]:
        """Read all data from GCS blob with in-memory caching.

        Args:
            require_lock: If True, acquire lock. If False, assume caller already has lock.
        """
        import logging
        import time
        logger = logging.getLogger(__name__)

        # Check cache first
        if self._cache is not None and self._cache_time is not None:
            cache_age = time.time() - self._cache_time
            if cache_age < self._cache_ttl:
                return self._cache

        # Only acquire lock if caller doesn't already have it (to avoid deadlock)
        def _do_read():
            try:
                bucket = _get_gcs_bucket()
                blob = bucket.blob(self.blob_name)
                content = blob.download_as_text()
            except NotFound:
                # The collection genuinely does not exist yet — the one honest empty.
                return []
            except Exception as e:
                logger.error(f"Error reading {self.blob_name}: {e}")
                raise StorageReadError(f"Could not read {self.blob_name}: {e}") from e

            if not content:
                return []
            try:
                result = json.loads(content)
            except json.JSONDecodeError as e:
                # Corrupt JSON is a failure, never an empty collection: returning [] here would
                # let the next write overwrite recoverable data with nothing.
                logger.error(f"Corrupt JSON in {self.blob_name}: {e}")
                raise StorageReadError(f"Corrupt JSON in {self.blob_name}: {e}") from e
            if not isinstance(result, list):
                raise StorageReadError(
                    f"{self.blob_name} holds {type(result).__name__}, expected a list"
                )
            # Update cache
            self._cache = result
            self._cache_time = time.time()
            return result

        if require_lock:
            with self.lock:
                return _do_read()
        else:
            return _do_read()

    def invalidate_cache(self) -> None:
        """Clear in-memory cache so the next read loads fresh data from GCS."""
        self._cache = None
        self._cache_time = None

    
    def _read_for_mutation(self) -> tuple[list[dict], int]:
        """Read the collection **fresh** with its GCS generation, for a read-modify-write.

        Deliberately bypasses the cache: a mutation must be built on what the bucket holds right
        now, and the returned generation is what makes the later write conditional. Generation 0
        means "no object yet", which ``if_generation_match=0`` enforces as create-only.
        """
        import logging
        logger = logging.getLogger(__name__)

        try:
            bucket = _get_gcs_bucket()
            blob = bucket.get_blob(self.blob_name)
            if blob is None:
                return [], 0
            content = blob.download_as_text()
            generation = int(blob.generation or 0)
        except NotFound:
            return [], 0
        except Exception as e:
            logger.error(f"Error reading {self.blob_name} for write: {e}")
            raise StorageReadError(f"Could not read {self.blob_name}: {e}") from e

        if not content:
            return [], generation
        try:
            data = json.loads(content)
        except json.JSONDecodeError as e:
            logger.error(f"Corrupt JSON in {self.blob_name}: {e}")
            raise StorageReadError(f"Corrupt JSON in {self.blob_name}: {e}") from e
        if not isinstance(data, list):
            raise StorageReadError(
                f"{self.blob_name} holds {type(data).__name__}, expected a list"
            )
        return data, generation

    def _mutate(self, apply):
        """Run one read-modify-write under a generation precondition.

        *apply* receives the current records and returns ``(new_data, result)``; returning
        ``None`` for *new_data* means "nothing to write". A concurrent writer invalidates our
        generation, so the server rejects the upload and the whole read-modify-write is retried
        against fresh data — the update is re-derived, never replayed blindly.
        """
        import logging
        from google.api_core.exceptions import PreconditionFailed

        logger = logging.getLogger(__name__)

        for attempt in range(self._MUTATE_ATTEMPTS):
            with self.lock:
                data, generation = self._read_for_mutation()
                new_data, result = apply(data)
                if new_data is None:
                    return result
                try:
                    self._write_data(
                        new_data, require_lock=False, if_generation_match=generation
                    )
                    return result
                except PreconditionFailed:
                    self.invalidate_cache()
                    logger.warning(
                        "⚠️ [JSONStore] %s changed under us (generation %s) — retry %s/%s",
                        self.blob_name,
                        generation,
                        attempt + 1,
                        self._MUTATE_ATTEMPTS,
                    )
        raise StorageReadError(
            f"Could not write {self.blob_name}: it kept changing under concurrent writers "
            f"({self._MUTATE_ATTEMPTS} attempts)"
        )

    def _write_data(
        self,
        data: list[dict],
        require_lock: bool = True,
        *,
        if_generation_match: Optional[int] = None,
    ):
        """Write all data to GCS blob and invalidate cache.

        Args:
            data: Data to write
            require_lock: If True, acquire lock. If False, assume caller already has lock.
            if_generation_match: Only write if the stored object is still this generation
                (0 = must not exist). Omit only for writes that intentionally ignore concurrency.
        """
        # Invalidate cache on write
        self._cache = None
        self._cache_time = None

        def _do_write():
            bucket = _get_gcs_bucket()
            blob = bucket.blob(self.blob_name)
            content = json.dumps(data, indent=2, default=str)
            if if_generation_match is None:
                blob.upload_from_string(content, content_type="application/json")
            else:
                blob.upload_from_string(
                    content,
                    content_type="application/json",
                    if_generation_match=if_generation_match,
                )

        if require_lock:
            with self.lock:
                _do_write()
        else:
            _do_write()
        
    
    def get_all(self) -> list[dict]:
        """Get all records."""
        return self._read_data()
    
    def get_by_id(self, id: str) -> Optional[dict]:
        """Get a record by ID."""
        data = self._read_data()
        for item in data:
            if item.get("id") == id:
                return item
        return None
    
    def find_one(self, **filters) -> Optional[dict]:
        """Find first record matching filters."""
        data = self._read_data()
        for item in data:
            if all(item.get(k) == v for k, v in filters.items()):
                return item
        return None
    
    def find_many(self, **filters) -> list[dict]:
        """Find all records matching filters."""
        data = self._read_data()
        results = []
        for item in data:
            if all(item.get(k) == v for k, v in filters.items() if v is not None):
                results.append(item)
        return results
    
    def insert(self, record: dict) -> dict:
        """Insert a new record (read-modify-write under a generation precondition)."""
        import logging
        import time
        logger = logging.getLogger(__name__)
        start_time = time.time()

        if "id" not in record:
            record["id"] = generate_id()
        if "created_at" not in record:
            record["created_at"] = now_iso()

        def _apply(data: list[dict]):
            return data + [record], record

        out = self._mutate(_apply)
        logger.info(
            "📝 [JSONStore.insert] %s written (elapsed: %.2fs)",
            self.blob_name,
            time.time() - start_time,
        )
        return out

    def insert_many(self, records: list[dict]) -> list[dict]:
        """Append many records in one read-modify-write (avoids N GCS round-trips)."""
        import logging
        import time
        logger = logging.getLogger(__name__)
        if not records:
            return []
        start_time = time.time()

        prepared: list[dict] = []
        for record in records:
            rec = dict(record)
            if "id" not in rec:
                rec["id"] = generate_id()
            if "created_at" not in rec:
                rec["created_at"] = now_iso()
            prepared.append(rec)

        def _apply(data: list[dict]):
            return data + prepared, prepared

        out = self._mutate(_apply)
        logger.info(
            "📝 [JSONStore.insert_many] Wrote %s records (elapsed: %.2fs)",
            len(out),
            time.time() - start_time,
        )
        return out

    def delete_ids(self, ids: list[str]) -> int:
        """Delete all records whose id is in *ids* in one read-modify-write."""
        if not ids:
            return 0
        id_set = set(ids)

        def _apply(data: list[dict]):
            new_data = [item for item in data if item.get("id") not in id_set]
            removed = len(data) - len(new_data)
            return (new_data if removed else None), removed

        return self._mutate(_apply)

    def delete_where_field_in(self, field: str, values: set) -> int:
        """Delete records where item[field] is in *values* (one read-modify-write)."""
        if not values:
            return 0

        def _apply(data: list[dict]):
            new_data = [item for item in data if item.get(field) not in values]
            removed = len(data) - len(new_data)
            return (new_data if removed else None), removed

        return self._mutate(_apply)

    def update(self, id: str, updates: dict) -> Optional[dict]:
        """Update a record by ID (read-modify-write under a generation precondition)."""

        def _apply(data: list[dict]):
            for i, item in enumerate(data):
                if item.get("id") == id:
                    merged = {**item, **updates, "updated_at": now_iso()}
                    new_data = list(data)
                    new_data[i] = merged
                    return new_data, merged
            return None, None

        return self._mutate(_apply)

    def delete(self, id: str) -> bool:
        """Delete a record by ID (read-modify-write under a generation precondition)."""

        def _apply(data: list[dict]):
            new_data = [item for item in data if item.get("id") != id]
            if len(new_data) == len(data):
                return None, False
            return new_data, True

        return self._mutate(_apply)

    def delete_many(self, **filters) -> int:
        """Delete all records matching filters (one read-modify-write)."""

        def _apply(data: list[dict]):
            new_data = [
                item for item in data
                if not all(item.get(k) == v for k, v in filters.items())
            ]
            deleted = len(data) - len(new_data)
            return (new_data if deleted else None), deleted

        return self._mutate(_apply)

    def count(self, **filters) -> int:
        """Count records matching filters."""
        return len(self.find_many(**filters))


# =============================================================================
# Store Instances (singleton pattern)
# =============================================================================

users_store = JSONStore("users")
repositories_store = JSONStore("repositories")
subscriptions_store = JSONStore("subscriptions")
security_issues_store = JSONStore("security_issues")
fix_suggestions_store = JSONStore("fix_suggestions")
audit_logs_store = JSONStore("audit_logs")
bulk_fix_suggestions_store = JSONStore("bulk_fix_suggestions")
roles_store = JSONStore("roles")
admin_audit_store = JSONStore("admin_audit")
# GitHub maintainer login → Slack workspace user (admin-managed; keyed by github_login_normalized)
maintainer_slack_mappings_store = JSONStore("maintainer_slack_mappings")


class DocumentStore:
    """Stores a single JSON document (dict) in GCS.

    Unlike JSONStore (which manages a list of records), DocumentStore holds
    one top-level dict — ideal for configuration or aggregated data like
    analytics snapshots.
    """

    def __init__(self, filename: str, cache_ttl: int = 60):
        self.blob_name = f"data/{filename}.json"
        self.lock = _get_lock(f"__doc_{filename}")
        self._cache: Optional[dict] = None
        self._cache_time: Optional[float] = None
        self._cache_ttl: int = cache_ttl  # seconds; use 0 to always re-fetch (live polling)

    # How many times patch() re-reads and re-merges after losing a generation race.
    _PATCH_ATTEMPTS = 5

    def _load(self) -> tuple[dict, int]:
        """Fetch the document and its generation. ``{}`` only when it genuinely is not there."""
        import logging as _log
        _logger = _log.getLogger(__name__)

        try:
            bucket = _get_gcs_bucket()
            blob = bucket.get_blob(self.blob_name)
            if blob is None:
                return {}, 0
            content = blob.download_as_text()
            generation = int(blob.generation or 0)
        except NotFound:
            return {}, 0
        except Exception as e:
            _logger.error(f"DocumentStore read {self.blob_name}: {e}")
            raise StorageReadError(f"Could not read {self.blob_name}: {e}") from e

        if not content:
            return {}, generation
        try:
            data = json.loads(content)
        except json.JSONDecodeError as e:
            _logger.error(f"Corrupt JSON in {self.blob_name}: {e}")
            raise StorageReadError(f"Corrupt JSON in {self.blob_name}: {e}") from e
        if not isinstance(data, dict):
            raise StorageReadError(
                f"{self.blob_name} holds {type(data).__name__}, expected an object"
            )
        return data, generation

    def get(self) -> dict:
        """Return the stored document, or {} if it doesn't exist yet.

        Raises :class:`StorageReadError` when the document exists but could not be read, so that
        an unreadable document never masquerades as an empty one (see the class docstring on
        :class:`JSONStore`).
        """
        import time

        with self.lock:
            if self._cache is not None and self._cache_time is not None:
                if time.time() - self._cache_time < self._cache_ttl:
                    return self._cache

            data, _generation = self._load()
            self._cache = data
            self._cache_time = time.time()
            return data

    def set(self, data: dict) -> None:
        """Overwrite the document with *data*.

        A full replacement does not depend on what was there, so it carries no precondition —
        unlike :meth:`patch`, which merges into the current content.
        """
        import logging as _log
        _logger = _log.getLogger(__name__)

        with self.lock:
            self._cache = None
            self._cache_time = None
            try:
                bucket = _get_gcs_bucket()
                blob = bucket.blob(self.blob_name)
                blob.upload_from_string(
                    json.dumps(data, indent=2, default=str),
                    content_type="application/json",
                )
                self._cache = data
                import time
                self._cache_time = time.time()
            except Exception as e:
                _logger.error(f"DocumentStore.set {self.blob_name}: {e}")
                raise

    def patch(self, updates: dict) -> dict:
        """Shallow-merge *updates* into the existing document and save.

        The read is fresh and its generation guards the write, so a failed read aborts the patch
        (rather than merging into ``{}`` and erasing the document) and a concurrent writer causes
        a re-read and re-merge instead of a silent overwrite.
        """
        return self.update(lambda current: {**current, **updates})

    def update(self, mutator) -> dict:
        """Replace the document with ``mutator(current)``, retrying when the generation changes.

        ``mutator`` runs again on each attempt against a fresh read, so two writers appending
        different keys both keep their events. It must return a dict and must not mutate
        ``current`` in place.
        """
        import time
        import logging as _log
        from google.api_core.exceptions import PreconditionFailed

        _logger = _log.getLogger(__name__)

        for attempt in range(self._PATCH_ATTEMPTS):
            with self.lock:
                current, generation = self._load()
                updated = mutator(current)
                if not isinstance(updated, dict):
                    raise StorageReadError(
                        f"{self.blob_name} update returned {type(updated).__name__}, expected an object"
                    )
                try:
                    bucket = _get_gcs_bucket()
                    blob = bucket.blob(self.blob_name)
                    blob.upload_from_string(
                        json.dumps(updated, indent=2, default=str),
                        content_type="application/json",
                        if_generation_match=generation,
                    )
                except PreconditionFailed:
                    self._cache = None
                    self._cache_time = None
                    _logger.warning(
                        "⚠️ [DocumentStore] %s changed under us (generation %s) — retry %s/%s",
                        self.blob_name,
                        generation,
                        attempt + 1,
                        self._PATCH_ATTEMPTS,
                    )
                    continue
                except Exception as e:
                    _logger.error(f"DocumentStore.update write {self.blob_name}: {e}")
                    raise
                self._cache = updated
                self._cache_time = time.time()
                return updated

        raise StorageReadError(
            f"Could not update {self.blob_name}: it kept changing under concurrent writers "
            f"({self._PATCH_ATTEMPTS} attempts)"
        )


analytics_doc_store = DocumentStore("analytics")

# Phase 2 org scan snapshots (written after each org scan run)
org_scan_repos_snapshot_store = DocumentStore("org_scan_repos", cache_ttl=0)
org_scan_issues_snapshot_store = DocumentStore("org_scan_issues", cache_ttl=0)
org_scan_issue_repo_map_store = DocumentStore("org_scan_issue_repo_map", cache_ttl=0)
org_scan_progress_store = DocumentStore("org_scan_progress", cache_ttl=0)
# Next automatic org scan (interval, local time in SCHEDULE_TIMEZONE, auto on/off), persisted for admin UI + scheduler.
org_scan_schedule_store = DocumentStore("org_scan_schedule", cache_ttl=0)
# Admin inactive-day window and last stale-repo report (survives deploys, same as other DocumentStores).
stale_repos_store = DocumentStore("stale_repos", cache_ttl=0)
# Maintainer/admin answers to "can this stale repository be archived?", keyed by lowercased
# owner/repo so one patch touches one repository.
stale_repo_archive_store = DocumentStore("stale_repo_archive_decisions", cache_ttl=0)
# Who was DMed about a repository, one event per key so a concurrent scan does not drop the other.
# The stale report itself stays free of this log: saving that report replaces the whole document.
stale_repo_dm_log_store = DocumentStore("stale_repo_dm_log", cache_ttl=0)
# Per–GitHub-org Slack destination (channel / conversation ID) for org-scan alerts (admin UI).
org_scan_slack_alerts_store = DocumentStore("org_scan_slack_alerts", cache_ttl=0)
# Per–GitHub-org Slack digest parents (chat.update as repos finish; seeded at scan start).
org_scan_slack_digest_store = DocumentStore("org_scan_slack_digest", cache_ttl=0)
# Parents to mark Terminated on Slack before a new run (after server restart / stale “Scanning”).
org_scan_slack_terminate_snapshot_store = DocumentStore(
    "org_scan_slack_terminate_snapshot", cache_ttl=0
)
# Bot workspace roster (users.list); synced to GCS for fast cold starts + periodic refresh.
slack_workspace_users_store = DocumentStore("slack_workspace_users", cache_ttl=0)
# Incremental maintainer logins during org scan (`data/maintainers.json` — same shape as export).
maintainers_registry_store = DocumentStore("maintainers", cache_ttl=0)
# Progress marker for the once-a-day GitHub email → Slack mapping pass. The mappings themselves stay in
# maintainer_slack_mappings.
maintainer_email_match_store = DocumentStore("maintainer_email_match", cache_ttl=0)
# Per-login no_email / slack_miss attempts for Match by email (skip cooldown). Separate from the
# daily progress marker so a completed day does not wipe attempt history.
maintainer_email_match_attempts_store = DocumentStore(
    "maintainer_email_match_attempts", cache_ttl=0
)
# Live progress for the admin Match by email button. The request only starts the job;
# the page polls this document. Separate from the daily progress marker and the attempt history.
maintainer_email_match_job_store = DocumentStore(
    "maintainer_email_match_job", cache_ttl=0
)


class MonthlyAnalyticsStore:
    """Stores daily analytics snapshots in per-month GCS files.

    File path:  data/analytics/MM-YYYY.json   (e.g. data/analytics/02-2026.json)

    File format::

        {
          "month": "02-2026",
          "generated_at": "<iso>",
          "days": {
            "2026-02-01": {
              "date": "2026-02-01",
              "repos": ["owner/repo", ...],
              "issues": [
                {
                  "id":           "GHSA-xxxx-xxxx-xxxx",
                  "repo":         "owner/repo",
                  "alert_number": 42,
                  "severity":     "high",
                  "package":      "lodash"
                }
              ]
            }
          }
        }

    The ``repos`` list contains every unique repo that had at least one
    outstanding issue on that date.  The ``issues`` list contains every
    individual outstanding alert so the graph can break them down by
    severity without extra API calls.
    """

    _CACHE_TTL = 300  # seconds

    def __init__(self):
        self._cache: dict = {}          # month_key -> {"data": dict, "ts": float}
        self._locks: dict = {}          # month_key -> threading.Lock

    def _lock(self, month_key: str):
        if month_key not in self._locks:
            self._locks[month_key] = _get_lock(f"__monthly_{month_key}")
        return self._locks[month_key]

    @staticmethod
    def _blob(month_key: str) -> str:
        return f"data/analytics/{month_key}.json"

    # ------------------------------------------------------------------
    def get_month(self, month_key: str) -> dict:
        """Return the monthly document or ``{}`` if not found."""
        import time
        import logging as _log
        _logger = _log.getLogger(__name__)

        with self._lock(month_key):
            entry = self._cache.get(month_key)
            if entry and time.time() - entry["ts"] < self._CACHE_TTL:
                return entry["data"]

            try:
                bucket = _get_gcs_bucket()
                blob = bucket.blob(self._blob(month_key))
                content = blob.download_as_text()
                data = json.loads(content) if content else {}
                if not isinstance(data, dict):
                    data = {}
            except NotFound:
                data = {}
            except Exception as exc:
                _logger.error(f"MonthlyAnalyticsStore.get_month {month_key}: {exc}")
                data = {}

            self._cache[month_key] = {"data": data, "ts": time.time()}
            return data

    def save_month(self, month_key: str, data: dict) -> None:
        """Overwrite a monthly document."""
        import time
        import logging as _log
        _logger = _log.getLogger(__name__)

        with self._lock(month_key):
            self._cache.pop(month_key, None)
            try:
                bucket = _get_gcs_bucket()
                blob = bucket.blob(self._blob(month_key))
                blob.upload_from_string(
                    json.dumps(data, indent=2, default=str),
                    content_type="application/json",
                )
                self._cache[month_key] = {"data": data, "ts": time.time()}
            except Exception as exc:
                _logger.error(f"MonthlyAnalyticsStore.save_month {month_key}: {exc}")
                raise

    def save_days_batch(self, all_days: dict) -> None:
        """Efficiently save many day-objects (keyed by ISO date string) to their
        respective monthly files.  One GCS write per month.
        """
        from datetime import datetime as _dt
        from datetime import timezone as _tz

        by_month: dict = {}
        for date_str, day_data in all_days.items():
            d = _dt.fromisoformat(date_str)
            mkey = d.strftime("%m-%Y")
            if mkey not in by_month:
                existing = self.get_month(mkey)
                by_month[mkey] = {
                    "month": mkey,
                    "generated_at": _dt.now(_tz.utc).isoformat(),
                    "days": dict(existing.get("days", {})),
                }
            by_month[mkey]["days"][date_str] = day_data

        for mkey, mdata in by_month.items():
            self.save_month(mkey, mdata)

    def get_days_range(self, from_date, to_date) -> list:
        """Return a list of day-objects (sorted by date) spanning the range.

        Loads only the monthly files that overlap the requested range.
        """
        from datetime import datetime as _dt

        needed_months: set = set()
        # Walk month-by-month (safe: always land on the 1st of the next month)
        y, m = from_date.year, from_date.month
        while (y, m) <= (to_date.year, to_date.month):
            needed_months.add(f"{m:02d}-{y}")
            m += 1
            if m > 12:
                m = 1
                y += 1

        days = []
        for mkey in sorted(needed_months):
            mdata = self.get_month(mkey)
            for date_str, day_obj in mdata.get("days", {}).items():
                try:
                    d = _dt.fromisoformat(date_str).date()
                except ValueError:
                    continue
                if from_date <= d <= to_date:
                    days.append(day_obj)

        days.sort(key=lambda x: x.get("date", ""))
        return days


monthly_analytics_store = MonthlyAnalyticsStore()


# =============================================================================
# Helper Functions
# =============================================================================

def dict_to_bulk_fix_suggestion(data: dict) -> BulkFixSuggestion:
    """Convert dictionary to BulkFixSuggestion."""
    return BulkFixSuggestion(**data)

def dict_to_user(data: dict) -> User:
    """Convert dict to User dataclass."""
    return User(**{k: v for k, v in data.items() if k in User.__dataclass_fields__})


def dict_to_repository(data: dict) -> Repository:
    """Convert dict to Repository dataclass."""
    return Repository(**{k: v for k, v in data.items() if k in Repository.__dataclass_fields__})


def dict_to_subscription(data: dict) -> Subscription:
    """Convert dict to Subscription dataclass."""
    return Subscription(**{k: v for k, v in data.items() if k in Subscription.__dataclass_fields__})


def dict_to_security_issue(data: dict) -> SecurityIssue:
    """Convert dict to SecurityIssue dataclass."""
    return SecurityIssue(**{k: v for k, v in data.items() if k in SecurityIssue.__dataclass_fields__})


def dict_to_fix_suggestion(data: dict) -> FixSuggestion:
    """Convert dict to FixSuggestion dataclass."""
    return FixSuggestion(**{k: v for k, v in data.items() if k in FixSuggestion.__dataclass_fields__})


