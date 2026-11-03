"""Security scanner service for discovering vulnerabilities."""

import asyncio
from typing import Dict, Any, List
from datetime import datetime, timezone

from config import Settings
from services.github_service import GitHubService
from models import (
    security_issues_store,
    repositories_store,
    fix_suggestions_store,
    generate_id,
    now_iso,
)


class ScannerService:
    """Service for scanning repositories for security issues."""
    
    def __init__(self, settings: Settings, github_service: GitHubService):
        self.settings = settings
        self.github_service = github_service
    
    def _map_severity(self, severity: str) -> str:
        """Map GitHub severity to our severity levels."""
        severity_map = {
            "critical": "critical",
            "high": "high",
            "moderate": "medium",
            "medium": "medium",
            "low": "low",
            "warning": "low",
            "note": "low",
            "error": "high",
        }
        return severity_map.get(severity.lower(), "medium")

    def _persist_repository_scan_sync(
        self,
        repo_id: str,
        owner: str,
        repo: str,
        new_issues: List[dict],
        resolved_issue_ids: List[str],
    ) -> None:
        """Run all GCS-backed JSON store writes in one shot (called via asyncio.to_thread)."""
        if new_issues:
            security_issues_store.insert_many(new_issues)
        if resolved_issue_ids:
            id_set = set(resolved_issue_ids)
            deleted_fix_count = fix_suggestions_store.delete_where_field_in("issue_id", id_set)
            security_issues_store.delete_ids(resolved_issue_ids)
            print(
                f"🧹 [Scanner] Cleaned up {len(resolved_issue_ids)} resolved issue(s) and "
                f"{deleted_fix_count} fix suggestion(s) for {owner}/{repo}"
            )
        repositories_store.update(repo_id, {"last_scan_at": now_iso()})

    async def scan_repository(
        self,
        repository: Dict[str, Any],
        token: str,
        *,
        trust_github_zero_open_alerts: bool = False,
    ) -> Dict[str, int]:
        """
        Scan a repository for security issues.

        Returns counts keyed two ways: ``dependabot``/``secret_scanning``/``code_scanning``/
        ``total`` are issues NEWLY discovered by this scan (not previously stored), while
        ``open_dependabot``/``open_secret_scanning``/``open_code_scanning``/``open_total``
        are ALL open alerts on GitHub right now — use the ``open_*`` keys when reporting a
        repo's current state to a user.

        Raises ``GitHubAlertsFetchError`` when an alert endpoint fails (permissions, wrong
        App installation) — before any store writes, so stored issues are never deleted as
        "resolved" on the strength of an error response.

        Raises ``RepositoryArchivedError`` when GitHub reports the repository as archived
        (``403 "Dependabot alerts are not available for archived repositories."``). An archived
        repository is not scannable: GitHub freezes its alerts, so they can never change and no
        fix PR can ever be opened against it. Callers stop tracking it rather than rescanning it
        on every pass forever.

        When ``trust_github_zero_open_alerts`` is True (org scan fast path after a probe confirmed
        no open alerts), skip paginated GitHub fetches and only reconcile local store.
        """
        owner = repository["owner"]
        repo = repository["name"]
        repo_id = repository["id"]

        results = {
            "dependabot": 0,
            "secret_scanning": 0,
            "code_scanning": 0,
            "total": 0,
            "open_dependabot": 0,
            "open_secret_scanning": 0,
            "open_code_scanning": 0,
            "open_total": 0,
        }

        # JSON store I/O is synchronous and blocks the asyncio event loop if awaited
        # from async code — load existing issues in a worker thread.
        existing_issues = await asyncio.to_thread(
            security_issues_store.find_many,
            repository_id=repo_id,
        )
        existing_alert_numbers = {
            (i["type"], i["github_alert_number"]): i["id"] for i in existing_issues
        }

        if trust_github_zero_open_alerts:
            resolved_issue_ids = [
                issue_id
                for issue_id in existing_alert_numbers.values()
            ]
            await asyncio.to_thread(
                self._persist_repository_scan_sync,
                repo_id,
                owner,
                repo,
                [],
                resolved_issue_ids,
            )
            return results

        current_alert_keys: set = set()
        new_issues: List[dict] = []

        cap = int(getattr(self.settings, "org_scan_max_alerts_per_repo", 0) or 0)
        max_items = cap if cap > 0 else None

        dependabot_alerts = await self.github_service.get_all_dependabot_alerts(
            owner, repo, token, state="open", max_items=max_items
        )

        for alert in dependabot_alerts:
            if not alert or not isinstance(alert, dict) or "number" not in alert:
                continue

            alert_key = ("dependabot", alert["number"])
            current_alert_keys.add(alert_key)

            if alert_key not in existing_alert_numbers:
                security = alert.get("security_advisory") or {}
                vuln = alert.get("security_vulnerability") or {}
                dependency = alert.get("dependency") or {}
                first_patched = vuln.get("first_patched_version") or {}
                package = vuln.get("package") or {}

                new_issues.append({
                    "id": generate_id(),
                    "repository_id": repo_id,
                    "github_alert_number": alert["number"],
                    "github_html_url": alert.get("html_url"),
                    "type": "dependabot",
                    "severity": self._map_severity(security.get("severity", "medium")),
                    "title": security.get("summary", "Dependency vulnerability"),
                    "description": security.get("description", ""),
                    "cve_id": security.get("cve_id"),
                    "cwes": [cwe.get("cwe_id") for cwe in security.get("cwes", []) if cwe and isinstance(cwe, dict)],
                    "package_name": package.get("name"),
                    "vulnerable_version": vuln.get("vulnerable_version_range"),
                    "patched_version": first_patched.get("identifier"),
                    "file_path": dependency.get("manifest_path"),
                    "status": "open",
                })
                results["dependabot"] += 1

        secret_alerts = await self.github_service.get_all_secret_scanning_alerts(
            owner, repo, token, state="open", max_items=max_items
        )

        for alert in secret_alerts:
            alert_key = ("secret_scanning", alert["number"])
            current_alert_keys.add(alert_key)

            if alert_key not in existing_alert_numbers:
                new_issues.append({
                    "id": generate_id(),
                    "repository_id": repo_id,
                    "github_alert_number": alert["number"],
                    "github_html_url": alert.get("html_url"),
                    "type": "secret_scanning",
                    "severity": "critical",
                    "title": f"Exposed {alert.get('secret_type_display_name', 'secret')}",
                    "description": f"A {alert.get('secret_type', 'secret')} was detected in the repository.",
                    "file_path": alert.get("locations", [{}])[0].get("path") if alert.get("locations") else None,
                    "line_number": alert.get("locations", [{}])[0].get("start_line") if alert.get("locations") else None,
                    "status": "open",
                })
                results["secret_scanning"] += 1

        code_alerts = await self.github_service.get_all_code_scanning_alerts(
            owner, repo, token, state="open", max_items=max_items
        )

        for alert in code_alerts:
            alert_key = ("code_scanning", alert["number"])
            current_alert_keys.add(alert_key)

            if alert_key not in existing_alert_numbers:
                rule = alert.get("rule", {})
                location = alert.get("most_recent_instance", {}).get("location", {})

                new_issues.append({
                    "id": generate_id(),
                    "repository_id": repo_id,
                    "github_alert_number": alert["number"],
                    "github_html_url": alert.get("html_url"),
                    "type": "code_scanning",
                    "severity": self._map_severity(rule.get("severity", "medium")),
                    "title": rule.get("description", "Code scanning alert"),
                    "description": rule.get("full_description") or alert.get("message", {}).get("text", ""),
                    "cwes": rule.get("tags", []),
                    "file_path": location.get("path"),
                    "line_number": location.get("start_line"),
                    "status": "open",
                })
                results["code_scanning"] += 1

        resolved_issue_ids = [
            issue_id
            for alert_key, issue_id in existing_alert_numbers.items()
            if alert_key not in current_alert_keys
        ]

        results["total"] = (
            results["dependabot"] +
            results["secret_scanning"] +
            results["code_scanning"]
        )
        results["open_dependabot"] = len(dependabot_alerts)
        results["open_secret_scanning"] = len(secret_alerts)
        results["open_code_scanning"] = len(code_alerts)
        results["open_total"] = (
            results["open_dependabot"]
            + results["open_secret_scanning"]
            + results["open_code_scanning"]
        )

        await asyncio.to_thread(
            self._persist_repository_scan_sync,
            repo_id,
            owner,
            repo,
            new_issues,
            resolved_issue_ids,
        )

        return results
