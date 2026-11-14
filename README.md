# DependOnMe (Open Source Software)

An AI security assistant for GitHub that works through Slack. DependOnMe gathers every security
alert across an organisation's repositories (vulnerable dependencies, leaked secrets and
code-scanning findings) into one place, writes fixes for them, and follows up with the people who
own each repository until the alerts are closed.

GitHub already raises the alerts. Many sit untouched because nobody is sure who owns the
repository or how to fix the problem. DependOnMe finds the owner, messages them in Slack and hands
them a ready-made fix. A person reviews every fix and decides whether to commit it, open a pull
request or merge it.

> **About this repository.** This is the open-source edition of DependOnMe. It began as an
> internal tool used in production, and was copied here with its organisation-specific
> configuration, integrations and deployment files removed. Everything that was hard-coded for one
> company (GitHub orgs, Slack workspace, LLM gateway, hosting) is now a setting, so any team can
> run it with its own GitHub, Slack and AI model.

## Features

| Component | What it does |
| --- | --- |
| Security alert hub | Pulls Dependabot, secret-scanning and code-scanning alerts from every subscribed repository into one dashboard, with daily, weekly, monthly and org-wide scans. |
| AI fix engine | Writes a fix for an alert and shows the diff. A maintainer reviews it, then commits it or opens a pull request in one click. It also suggests when an alert is safe to dismiss. |
| One-click dismiss | Dismisses false positives through the GitHub API, with the reason recorded. |
| Slack agent | An LLM tool loop that DMs maintainers about their open issues, and answers questions or takes actions when @mentioned. |
| Maintainer mapping | Works out who owns each repository and matches GitHub users to Slack users by email. |
| Stale-repo review | Flags repositories with no recent push and asks their maintainers in Slack whether to archive them. |
| Lock-file workflows | GitHub Actions that refresh Node and Go lock files after a dependency fix. Off by default. |

Everything beyond sign-in is optional: Slack, the LLM, org scans and the lock-file workflows each
switch on when their settings are filled in, and the backend logs which ones are on at startup.

## Requirements

- Python 3.12+ and Node.js 24+ (or Docker)
- A GitHub OAuth app for sign-in, and a GitHub App for org-wide scanning and pull requests
- A Google Cloud Storage bucket for data files
- Optional: a Slack app ([manifest](docs/slack-app-manifest.yaml)) and an OpenAI-compatible LLM
  endpoint (OpenAI, Anthropic, Azure OpenAI, OpenRouter, a LiteLLM proxy, or a local model)

## Quick start

```bash
cp .env.example .env
# Fill in SECRET_KEY, ENCRYPTION_KEY, GITHUB_CLIENT_ID, GITHUB_CLIENT_SECRET,
# GCS_BUCKET_NAME and ADMIN_GITHUB_LOGINS. See docs/CONFIGURATION.md for the rest.

docker compose up
```

Or run the two halves directly:

```bash
# Backend
cd backend
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
uvicorn main:app --reload --port 8000

# Frontend (second terminal)
cd frontend
npm install
npm run dev
```

- Web app: http://localhost:4321
- API: http://localhost:8000 (interactive docs at `/docs` when `DEBUG=true`)

## Documentation

- [Configuration](docs/CONFIGURATION.md): every setting, GitHub and Slack app setup, LLM providers
- [Architecture](docs/ARCHITECTURE.md): components, data flow and API
- [Slack app manifest](docs/slack-app-manifest.yaml)

## Development

```bash
cd backend && pip install -r requirements-dev.txt && python -m pytest -q
cd frontend && npm run type-check && npm run build
scripts/check-denylist.sh   # fails on real-looking Slack IDs and on DENYLIST_PATTERNS
```

## Project layout

```
backend/    FastAPI service: routers, services (GitHub, AI, Slack agent, org scan), tests
frontend/   React + TypeScript + Vite + Tailwind single-page app
docs/       Configuration, architecture, Slack app manifest
scripts/    Repository checks
.github/    CI and the lock-file updater workflows
```
