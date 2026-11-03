# Architecture

DependOnMe is a FastAPI backend, a React single-page app, and a Slack agent that runs inside the
backend process. It talks to three outside systems: GitHub (alerts, code, pull requests), Slack
(DMs, channel posts, the agent), and an OpenAI-compatible LLM endpoint (fixes, dismiss
suggestions, the agent's reasoning).

```mermaid
graph LR
    Browser[Web app<br/>React + Vite] -->|REST /api| API[Backend<br/>FastAPI]
    Slack[Slack workspace] <-->|Socket Mode| Agent[Slack agent<br/>in the backend]
    Agent --> API
    API --> GitHub[GitHub API<br/>OAuth app + GitHub App]
    API --> LLM[LLM endpoint<br/>OpenAI-compatible]
    Agent --> LLM
    API --> Store[(Storage<br/>JSON documents in GCS)]
```

## Backend

`backend/main.py` builds the app. At startup it logs which optional integrations are on
(`Settings.feature_summary()`) and seeds the admin roles from `ADMIN_GITHUB_LOGINS`. When
`ENABLE_REMOTE_SOCKETS` is on, it also starts the background workers: the org-scan scheduler and
analytics collection (which run only in the replica holding the background-worker lease), the
Slack roster sync, and the Slack agent.

### Services (`backend/services/`)

| Area | Modules | What they do |
| --- | --- | --- |
| GitHub | `github_service.py`, `github_app_auth.py`, `repo_access.py` | REST calls, GitHub App installation tokens per org, choosing which token acts on a repository. |
| Alert hub | `scanner_service.py`, `org_scan_service.py`, `org_scan_start.py`, `org_scan_schedule.py`, `orphaned_issue_cleanup.py` | Fetch Dependabot, secret-scanning and code-scanning alerts for subscribed repositories and for every repository in `ORG_SCAN_GITHUB_ORGS`, on the cadence admins set. |
| AI fixes | `llm_client.py`, `ai_service.py`, `dependency_name_guard.py`, `issue_dismiss_analysis.py`, `org_scan_critical_autofix.py` | One LLM client; fix generation with diffs; a guard that rejects fixes naming unknown npm packages; dismiss suggestions; optional automatic fixes for critical alerts. |
| Maintainers | `repo_maintainers.py`, `repo_maintainers_sync.py`, `maintainers_registry.py`, `maintainer_slack_mapping.py`, `email_slack_mapping.py`, `slack_workspace_roster.py`, `maintainer_slack_mentions.py` | Work out who maintains each repository from collaborators, teams and recent contributors, and match GitHub users to Slack members by email. |
| Slack | `notification_service.py`, `org_scan_slack_digest.py`, `slack_agent.py`, `slack_mention_triage.py`, `slack_activity_alerts.py` | DMs and channel posts; one digest per org per scan plus one DM per maintainer; the agent's tool loop; deciding whether a channel message is addressed to the bot; the optional activity mirror channel. |
| Stale repositories | `stale_repo_service.py` | Flag repositories with no push for an admin-set number of days and record maintainers' archive or keep answers. |
| Platform | `auth_service.py`, `analytics_service.py`, `background_lease.py`, `cron_service.py` | GitHub and Slack OAuth; daily snapshots of open alerts for the trend charts; a single-writer lease so only one replica runs background loops; next-scan time for subscriptions. |

### Slack agent

`SlackAgentService` connects over Socket Mode (`SLACK_APP_TOKEN`), so it needs no public URL. Each
message runs an LLM tool loop: the model can list repositories and alerts, explain an alert,
start an AI fix and open a pull request, mute alerts, edit maintainers, change the scan schedule
(admins only) and answer the stale-repository archive question. Every tool checks the asking
person's GitHub identity and role first. The system prompt is filled from `BOT_NAME`,
`ORG_DISPLAY_NAME` and `SCHEDULE_TIMEZONE`.

The Slack agent needs an LLM that supports tool calling. Fix generation does not.

### Storage

Data lives as JSON documents in the bucket named by `GCS_BUCKET_NAME`
(`backend/models/json_store.py`). `JSONStore` holds record collections (users, repositories,
subscriptions, security issues, fix suggestions, roles, audit logs, maintainer mappings) and
`DocumentStore` holds single documents (org-scan progress and snapshots, the scan schedule,
stale-repository reports and answers, Slack digests, the workspace roster, analytics). Writes use
GCS object generations for optimistic concurrency.

### Roles

| Role | Access |
| --- | --- |
| `admin` | Everything, including org-scan settings, maintainer mappings, roles and the audit log. Seeded from `ADMIN_GITHUB_LOGINS`. |
| `analytics_viewer` | The analytics pages. |
| `user` | Their own subscribed repositories, plus org-scanned repositories they maintain. |

Actions on a repository (fix, commit, open a pull request, dismiss) also require GitHub access to
that repository.

## API

All routes are under `/api`; interactive docs are at `/docs`.

| Prefix | Purpose |
| --- | --- |
| `/api/auth` | GitHub sign-in, Slack account linking, current user. |
| `/api/repos` | Browse, subscribe to and scan repositories; bulk fixes per repository. |
| `/api/issues` | List alerts; generate, commit or open a pull request for a fix; dismiss; dismiss analysis. |
| `/api/subscriptions` | Per-user subscriptions. |
| `/api/admin` | Users and roles, org scan and its schedule, monitored repositories, maintainer mappings, Slack channels, audit log. |
| `/api/admin/stale-repos` | The stale-repository report and settings. |
| `/api/analytics` | Alert trend data. |
| `/api/health`, `/api/version` | Health and version. |
| `/api/config/public` | Bot name, organisation name, project link and schedule timezone for the web app. No sign-in needed. |

## Main flows

**Org scan.** The scheduler (or an admin, in the web app or Slack) starts a scan. For each org in
`ORG_SCAN_GITHUB_ORGS` it lists repositories, fetches the three alert types, resolves
maintainers, and saves issues and a snapshot. When the scan finishes it posts one digest per org to
the configured channel and DMs each mapped maintainer a summary of their open alerts and stale
repositories. With `ORG_SCAN_AUTO_CRITICAL_FIX=true`, critical alerts get an AI fix and a pull
request automatically.

**AI fix.** The backend reads the affected files, asks the LLM for a fix, checks it (for example,
that new npm package names exist), and shows the diff. A person commits it to a branch or opens a
pull request. If `package.json` or `go.mod` changed and the lock-file workflows are configured,
the backend dispatches the matching workflow to regenerate the lock file on that branch.

**Dismiss.** A person dismisses an alert with a reason through the GitHub API; the reason is kept
in the audit log. The AI can suggest which alerts look safe to dismiss, but a person confirms each
one.

**Stale repositories.** Repositories with no push for longer than the saved number of days are
listed for admins and included in the maintainer DM with an archive or keep menu. An answer is
recorded; recording "archive" does not archive anything on GitHub.

## Frontend

`frontend/src` is a Vite + React + TypeScript app styled with Tailwind and shadcn/ui
(`frontend/components/ui`). `src/lib/api.ts` holds every API call. `/app/*` is the signed-in
dashboard (repositories, issues, settings) and `/admin/*` the admin area. The bot name and
timezone come from `/api/config/public` through `src/hooks/usePublicConfig.tsx`.
