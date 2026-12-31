#!/usr/bin/env bash
# Example authd notification hook.
# Copy to scripts/notify.sh (`chmod +x scripts/notify.sh`) and customize.
#
# authd passes these environment variables on state transitions:
#   CLIENT  - configured client name (e.g. "gmail-cli", "nest-sdm")
#   ACCOUNT - account email for multi-account clients, or empty string
#   STATUS  - "BROKEN", "RECOVERED", or "ERROR" (after 3 consecutive failures)
#   HINT    - reauth_hint from config.toml (or "back to normal" on recovery)

set -euo pipefail

MSG="authd: ${CLIENT}${ACCOUNT:+ (${ACCOUNT})} is ${STATUS} — ${HINT}"

# Option 1: ntfy.sh
# curl -sS --fail -d "$MSG" "https://ntfy.sh/your-private-topic"

# Option 2: Slack / Discord webhook
# PAYLOAD=$(python3 -c 'import json,sys; print(json.dumps({"text": sys.argv[1]}))' "$MSG")
# curl -sS --fail -X POST -H "Content-Type: application/json" -d "$PAYLOAD" "$WEBHOOK_URL"

# Default: log to stderr (captured by journald when run under systemd)
echo "$MSG" >&2
