# Configuration

The backend reads every setting from environment variables, or from a `.env` file in the
repository root. [`.env.example`](../.env.example) lists them all with their defaults. Only the
required block is needed to start; each optional integration switches on when its settings are
filled in, and the backend logs one line per integration at startup saying whether it is on.

> **Access control is yours to add.** Any GitHub account can sign in to DependOnMe. Signed-in
> users can subscribe their own repositories and generate AI fixes, which spends your LLM budget.
> Put the web app and API behind your own access control (an SSO proxy, VPN or IP allowlist),
> or restrict who can authorise your GitHub OAuth app.

## Required

| Variable | Purpose |
| --- | --- |
| `SECRET_KEY` | Signs session tokens (JWT). At least 32 characters. Generate with `python -c "import secrets; print(secrets.token_hex(32))"`. |
| `ENCRYPTION_KEY` | Encrypts stored GitHub and Slack tokens. At least 32 characters; generate the same way. Changing it makes stored tokens unreadable. |
| `GITHUB_CLIENT_ID`, `GITHUB_CLIENT_SECRET` | GitHub OAuth app used for sign-in (see below). |
| `GCS_BUCKET_NAME` | Google Cloud Storage bucket that holds the data files. Credentials come from Application Default Credentials (`GOOGLE_APPLICATION_CREDENTIALS`, or the workload identity of the host). |
| `ADMIN_GITHUB_LOGINS` | Comma-separated GitHub logins that get the admin role. Admins can grant roles to others from the web app. Each login is bound to the numeric ID of the first GitHub account that signs in with it (stored in `data/admin_identity_pins.json`), so if someone renames their account and another person registers the old login, the newcomer gets nothing. To move a login to another account, delete its entry from that file. The same applies to `SUPER_ADMIN_GITHUB_LOGINS`. Removing a login from this list revokes the admin role it was given at startup on the next restart; a role an admin set in the web app stays until it is changed there. |

## URLs

| Variable | Default | Purpose |
| --- | --- | --- |
| `FRONTEND_URL` | `http://localhost:4321` | Public URL of the web app. Used for OAuth redirects and links in Slack messages. |
| `BACKEND_URL` | `http://localhost:8000` | Public URL of the API. Used for the Slack OAuth redirect. |
| `CORS_ORIGINS` | `http://localhost:4321,http://127.0.0.1:4321` | Comma-separated (or a JSON list). |
| `DEBUG` | `false` | |
| `VITE_API_URL` | | Frontend build setting: the API URL the browser calls. |

## Branding

| Variable | Default | Purpose |
| --- | --- | --- |
| `BOT_NAME` | `DependOnMe` | The name the Slack agent uses for itself, and the name in DMs and pull request footers. |
| `ORG_DISPLAY_NAME` | | Your organisation's name, used in prompts and UI copy. |
| `PROJECT_URL` | | Link shown in pull request footers. No link when empty. |
| `SCHEDULE_TIMEZONE` | `UTC` | IANA timezone for the org-scan schedule and the daily Slack activity thread. |

The web app reads these from `GET /api/config/public`.

## LLM

AI fixes, dismiss suggestions and the Slack agent use one OpenAI-compatible
`/chat/completions` client ([`backend/services/llm_client.py`](../backend/services/llm_client.py)).
With no `LLM_API_KEY`, AI features are off and everything else works.

| Variable | Default | Purpose |
| --- | --- | --- |
| `LLM_API_KEY` | | API key. Empty = AI features off. |
| `LLM_BASE_URL` | OpenAI | Base URL of any OpenAI-compatible endpoint, including the `/v1` suffix. |
| `LLM_MODEL` | | Model name. Required when `LLM_API_KEY` is set; the backend refuses to start without it. |
| `LLM_EXTRA_HEADERS` | | JSON object of extra request headers, for gateways that need them. |
| `LLM_TIMEOUT_SEC` | `600` | Request timeout. Large fix prompts can take minutes. |

Provider settings:

| Provider | `LLM_BASE_URL` | Notes |
| --- | --- | --- |
| OpenAI | (empty) | |
| Anthropic | `https://api.anthropic.com/v1/` | Anthropic's OpenAI SDK compatibility endpoint. |
| Azure OpenAI | `https://<resource>.openai.azure.com/openai/v1/` | `LLM_MODEL` is the deployment name. |
| OpenRouter | `https://openrouter.ai/api/v1` | |
| LiteLLM proxy | `https://<your-proxy>/v1` | Also the route to Bedrock, Vertex and other providers without an OpenAI-compatible API. |
| Ollama / vLLM | `http://localhost:11434/v1` / `http://<host>:8000/v1` | Fix generation works with most models. The Slack agent needs a model that supports tool calling. |

## GitHub

### OAuth app (sign-in)

1. GitHub → Settings → Developer settings → OAuth Apps → New OAuth App.
2. Authorization callback URL: `<FRONTEND_URL>/auth/callback`.
3. Copy the client ID and a new client secret into `GITHUB_CLIENT_ID` and `GITHUB_CLIENT_SECRET`.

Sign-in requests the scopes `repo read:user user:email read:org`, so people can see and act on
the repositories they already have access to.

### GitHub App (org scans, fixes and pull requests)

Install a GitHub App on each organisation you scan.

| Variable | Purpose |
| --- | --- |
| `GITHUB_APP_ID` | The app's ID. |
| `GITHUB_APP_PRIVATE_KEY` | PEM content (newlines may be written as `\n`) or a path to the `.pem` file. |
| `GITHUB_APP_INSTALLATION_ID` | Installation ID used when an org is not in the map below. |
| `GITHUB_APP_INSTALLATION_IDS` | JSON object of installation IDs per org: `{"acme":"123","acme-labs":"456"}`. |
| `SUPER_ADMIN_GITHUB_LOGINS` | Comma-separated logins with visibility over every org-scanned repository, typically a service account. |
| `GITHUB_ORG_SCAN_TOKEN` | Deprecated fallback: a personal access token used when no GitHub App is configured. |

Repository permissions the app needs:

| Permission | Access | Used for |
| --- | --- | --- |
| Metadata | Read | Listing repositories |
| Administration | Read | Collaborators and teams, to find maintainers |
| Contents | Read and write | Reading files for fixes; committing fixes to branches |
| Pull requests | Read and write | Opening fix pull requests and tracking their state |
| Dependabot alerts | Read and write | Reading alerts; dismissing them |
| Secret scanning alerts | Read and write | Reading alerts; dismissing them |
| Code scanning alerts | Read and write | Reading alerts; dismissing them |

## Rate limits

Per-user hourly limits on actions that spend LLM tokens or GitHub API quota. A request over the
limit gets HTTP 429 with `Retry-After` (in Slack, a short reply). Counts are kept in memory, so
with several backend replicas each replica counts separately. `0` turns a limit off.

| Variable | Default | Counts |
| --- | --- | --- |
| `RATE_LIMIT_AI_PER_HOUR` | `30` | Fix generation, bulk fix generation, dismiss analysis |
| `RATE_LIMIT_SCAN_PER_HOUR` | `30` | Manual repository scans |
| `RATE_LIMIT_SLACK_TURNS_PER_HOUR` | `60` | Messages and button clicks the Slack agent answers |

## Sessions and browser security

Session tokens last `JWT_EXPIRY_HOURS` (default 24). Signing out ends every session of that user
on all devices. The frontend container sends a Content-Security-Policy that allows only its own
origin plus Google Fonts; if the API is on a different origin, set `CSP_CONNECT_SRC` on the
frontend container to that origin (for example `https://api.dependonme.example.com`).

## Org scan

| Variable | Default | Purpose |
| --- | --- | --- |
| `ORG_SCAN_GITHUB_ORGS` | | Comma-separated organisations to scan. Empty = org scan off. |
| `ORG_SCAN_EXCLUDED_GITHUB_LOGINS` | | Comma-separated logins never treated as maintainers: bots, service accounts, test users. |
| `ORG_SCAN_AUTO_CRITICAL_FIX` | `false` | After each repository is scanned, generate an AI fix and open a pull request for critical alerts. Off by default because it opens pull requests without anyone asking. |
| `ORG_SCAN_MULTI_INSTANCE` | `false` | Set to `true` when more than one backend replica serves traffic. |
| `ORG_SCAN_MAX_ALERTS_PER_REPO` | `0` | Cap on alerts fetched per alert type per repository. `0` = no cap. |
| `ORG_SCAN_MAX_REPOS_PER_ORG` | `0` | For testing: cap on repositories scanned per org. `0` = no cap. |
| `ORG_SCAN_ONE_REPO_PER_ORG` | `false` | For testing: scan one repository per org, then finish normally. |

Admins set the scan cadence (daily, weekly, every two weeks) and run time in the web app. The
time is in `SCHEDULE_TIMEZONE`.

## Slack

Create the app from [`slack-app-manifest.yaml`](slack-app-manifest.yaml); it lists every scope
and event the bot uses. The web app works without Slack.

| Variable | Purpose |
| --- | --- |
| `SLACK_CLIENT_ID`, `SLACK_CLIENT_SECRET`, `SLACK_SIGNING_SECRET` | App credentials, used when people link their Slack account. Redirect URL: `<BACKEND_URL>/api/auth/slack/callback`. |
| `SLACK_BOT_TOKEN` | Bot User OAuth Token (`xoxb-…`): DMs, channel posts, the workspace roster and matching GitHub users to Slack users by email. |
| `SLACK_APP_TOKEN` | App-level token (`xapp-…`) with `connections:write`. Turns on the Slack agent over Socket Mode; no public Request URL is needed. Without it, DMs are still sent but buttons and menus in them do nothing. The agent answers questions about security data only in DMs, the assistant pane and private channels, never in public channels or channels shared with another organization. Identity, maintainer, pull request closing and org-scan changes run only when the conversation contains nothing but the requester's own messages. |
| `SLACK_ORG_SCAN_NOTIFY_CHANNEL` | Channel (name or ID) for org-scan digests and autofix notices. The bot must be a member. |
| `SLACK_ORG_SCAN_NOTIFY_CHANNELS` | JSON object of per-org channel overrides: `{"acme":"#acme-security"}`. Admins can also set these in the web app. |
| `SLACK_ACTIVITY_ALERTS_CHANNEL` | Channel that mirrors what maintainers do through the Slack agent (fix triggered, pull request opened, alerts muted), one thread per day. |
| `SLACK_SUPPORT_CONTACT_ID` | Slack member ID people are pointed to when their GitHub and Slack accounts cannot be matched. |
| `STALE_ARCHIVE_NOTIFY_SLACK_USER_ID` | Slack member ID tagged when a maintainer confirms a stale repository can be archived. |
| `SLACK_MENTION_TRIAGE_ENABLED` | Default `true`. See below. |
| `SLACK_ORG_SCAN_DM_TEST_USER_ID` | For testing: send every org-scan DM to this one member instead of the maintainers. |

### Messages that are not for the bot

When the bot is @mentioned in a channel, or someone replies without a tag in a thread it is in,
one short LLM call first decides whether the message is addressed to the bot. If people are only
talking *about* it, it reacts with an emoji instead of answering; if people are talking to each
other, it does neither. DMs, the assistant pane, and threads where only the sender and the bot
have spoken are always answered. If the check fails or is unsure, the bot answers. Set
`SLACK_MENTION_TRIAGE_ENABLED=false` to answer every mention and thread reply.

### Running locally next to production

Slack spreads Socket Mode events across every open connection of one app, so a laptop using the
production tokens would take real users' messages. Create a separate Slack app for development.

`ENABLE_REMOTE_SOCKETS` controls whether this process opens the Socket Mode connection and takes
the background-worker lease that runs scheduled org scans. It defaults to off when `DEBUG=true` or
the URLs point at localhost, and to on otherwise. Set it explicitly to override.

## Lock-file workflows

After a dependency fix changes `package.json` or `go.mod`, the backend can dispatch
[`node-lock-file-updater.yml`](../.github/workflows/node-lock-file-updater.yml) or
[`go-lock-file-updater.yml`](../.github/workflows/go-lock-file-updater.yml) to regenerate the
lock file on the fix branch. This is off until `LOCKFILE_WORKFLOW_REPO` is set.

| Variable | Purpose |
| --- | --- |
| `LOCKFILE_WORKFLOW_REPO` | `owner/repo` of a **private** repository you copy the two workflow files into. Run logs name the repositories being fixed, so do not use a public repository or a fork of this one. |
| `LOCKFILE_DISPATCH_TOKEN` | Token with Actions read/write on `LOCKFILE_WORKFLOW_REPO`. Not needed when the GitHub App is installed on that repository's owner with Actions read/write. |

In that repository, add the Actions secret `DEPENDONME_TARGET_GITHUB_TOKEN`: a fine-grained token
with Contents read and write on the repositories being fixed (and read access to any private Go
modules). The workflows use only this secret; the backend never sends a token as a workflow input,
because inputs are visible to anyone who can read the repository's runs.

Package managers can run code from the repository they install in (`.pnpmfile.cjs`, a
`.yarnrc` `yarnPath` or plugins) even with lifecycle scripts off. The Node workflow therefore
runs the package manager in a separate job that has no secrets and no `GITHUB_TOKEN`
permissions, and a second job with a fresh checkout copies in only lock file paths and commits
with git hooks disabled. The Go workflow runs no code from the repository.

## Troubleshooting

- **The backend exits at startup:** `SECRET_KEY` and `ENCRYPTION_KEY` are required (at least
  32 characters each), and `LLM_MODEL` is required when `LLM_API_KEY` is set.
- **GitHub sign-in fails with a redirect error:** the OAuth app's callback URL must be exactly
  `<FRONTEND_URL>/auth/callback`.
- **Matching GitHub users to Slack users by email returns an error:** the bot needs
  `users:read.email` and a `SLACK_BOT_TOKEN`. If you added the scope after installing, reinstall
  the app.
- **The Slack agent does not answer:** check that `SLACK_APP_TOKEN` is set, that the startup log
  shows `slack_agent` on, and that `ENABLE_REMOTE_SOCKETS` is not off.
