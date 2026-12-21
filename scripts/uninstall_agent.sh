#!/usr/bin/env bash
set -euo pipefail

PLIST_LABEL="com.localdevmcp.agent"
PLIST_PATH="${HOME}/Library/LaunchAgents/${PLIST_LABEL}.plist"
USER_DOMAIN="gui/$(id -u)"

echo "==> Stopping and removing ${PLIST_LABEL}..."
launchctl bootout "${USER_DOMAIN}/${PLIST_LABEL}" >/dev/null 2>&1 || true
rm -f "${PLIST_PATH}"
echo "==> Done. You can also remove ~/.local/bin/local-dev-agent if desired."
