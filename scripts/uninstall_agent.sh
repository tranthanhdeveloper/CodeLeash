#!/usr/bin/env bash
set -euo pipefail

PLIST_LABEL="com.codeleash.agent"
PLIST_PATH="${HOME}/Library/LaunchAgents/${PLIST_LABEL}.plist"
LEGACY_PLIST_LABEL="com.localdevmcp.agent"
LEGACY_PLIST_PATH="${HOME}/Library/LaunchAgents/${LEGACY_PLIST_LABEL}.plist"
USER_DOMAIN="gui/$(id -u)"

echo "==> Stopping and removing ${PLIST_LABEL}..."
launchctl bootout "${USER_DOMAIN}/${PLIST_LABEL}" >/dev/null 2>&1 || true
rm -f "${PLIST_PATH}"

if launchctl print "${USER_DOMAIN}/${LEGACY_PLIST_LABEL}" >/dev/null 2>&1 || [ -f "${LEGACY_PLIST_PATH}" ]; then
  echo "==> Also removing legacy ${LEGACY_PLIST_LABEL}..."
  launchctl bootout "${USER_DOMAIN}/${LEGACY_PLIST_LABEL}" >/dev/null 2>&1 || true
  rm -f "${LEGACY_PLIST_PATH}"
fi

echo "==> Done. You can also remove ~/.local/bin/codeleash-agent if desired."
