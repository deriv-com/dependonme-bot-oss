#!/usr/bin/env bash
# Fail when tracked files contain terms that must never be committed.
#
# Built-in patterns catch real-looking Slack member and channel IDs. Organisation-specific
# terms (company names, internal hostnames, private org logins) are not listed here, so this
# file does not leak them: pass them as an extended regex in DENYLIST_PATTERNS, for example
#
#   DENYLIST_PATTERNS='acme-corp|internal\.acme\.dev' scripts/check-denylist.sh
#
# In CI the value comes from the DENYLIST_PATTERNS repository secret, which GitHub masks in logs.
set -euo pipefail

cd "$(git rev-parse --show-toplevel)"

# Slack IDs: U/C/G/W, then 0, then 8+ uppercase letters or digits. Case-sensitive.
slack_ids='(^|[^A-Za-z0-9])[UCGW]0[0-9A-Z]{8,}([^A-Za-z0-9]|$)'

# Skip lock files and vendored code, where hashes trip the Slack ID pattern.
excludes=(
  ':(exclude)**/package-lock.json'
  ':(exclude)frontend/vendor/**'
)

failed=0
if git grep --untracked -n -I -E "$slack_ids" -- . "${excludes[@]}"; then
  echo "::error::Real-looking Slack IDs found above. Use configuration or placeholders such as U00000001."
  failed=1
fi

if [ -n "${DENYLIST_PATTERNS:-}" ]; then
  if git grep --untracked -n -I -i -E "${DENYLIST_PATTERNS}" -- . "${excludes[@]}"; then
    echo "::error::Denied terms found above. Replace them with neutral examples or configuration."
    failed=1
  fi
else
  echo "::notice::DENYLIST_PATTERNS is not set; only the built-in checks ran."
fi

[ "$failed" -eq 0 ] || exit 1
echo "Deny-list check passed."
