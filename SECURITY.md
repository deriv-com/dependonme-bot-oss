# Security policy

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub: open the repository's **Security** tab and
choose **Report a vulnerability**. Do not open a public issue.

Include what you found, how to reproduce it, and the impact you expect. We aim to acknowledge a
report within three working days and to agree a disclosure date with you once a fix is ready.

## Supported versions

Security fixes go into the latest release only.

## Deployment notes

DependOnMe holds tokens that can read and change your repositories, so treat a deployment as
sensitive:

- Any GitHub account can sign in. Put the app behind your own access control (an SSO proxy,
  VPN or IP allowlist), or restrict who can authorise your GitHub OAuth app.
- Keep `SECRET_KEY`, `ENCRYPTION_KEY`, the GitHub App private key and Slack tokens in a secret
  manager, never in the repository.
- Give the GitHub App and any tokens only the permissions listed in
  [docs/CONFIGURATION.md](docs/CONFIGURATION.md).
- Run the lock-file workflows from a private repository.
- Leave `ORG_SCAN_AUTO_CRITICAL_FIX` off unless you want pull requests opened without review.
