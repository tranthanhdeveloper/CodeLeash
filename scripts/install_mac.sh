#!/usr/bin/env bash
set -euo pipefail

PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SHARE_DIR="${HOME}/.local/share/codeleash"
CONFIG_DIR="${HOME}/.config/codeleash"
CONFIG_FILE="${CONFIG_DIR}/config.json"
STATE_DIR="${HOME}/.local/state/codeleash"
LEGACY_CONFIG_DIR="${HOME}/.config/local-dev-mcp"
LEGACY_STATE_DIR="${HOME}/.local/state/local-dev-mcp"
BIN_DIR="${HOME}/.local/bin"
WRAPPER_BIN="${BIN_DIR}/codeleash-mcp"
CLI_ALIAS_BIN="${BIN_DIR}/codeleash"
LEGACY_WRAPPER_BIN="${BIN_DIR}/local-dev-mcp"
AGENT_BIN="${BIN_DIR}/codeleash-agent"
PLIST_LABEL="com.codeleash.agent"
LEGACY_PLIST_LABEL="com.localdevmcp.agent"
LAUNCH_AGENTS_DIR="${HOME}/Library/LaunchAgents"
PLIST_PATH="${LAUNCH_AGENTS_DIR}/${PLIST_LABEL}.plist"
LEGACY_PLIST_PATH="${LAUNCH_AGENTS_DIR}/${LEGACY_PLIST_LABEL}.plist"

# Pick the best available Python 3 (Homebrew > PATH > Apple /usr/bin/python3)
if [ -x "/opt/homebrew/bin/python3" ]; then
  PYTHON_BIN="/opt/homebrew/bin/python3"
elif command -v python3 >/dev/null 2>&1; then
  PYTHON_BIN="$(command -v python3)"
else
  PYTHON_BIN="/usr/bin/python3"
fi

# When installed from a downloaded release archive (no .git checkout), copy runtime
# files into ~/.local/share/codeleash so users can safely delete the Downloads folder.
if [ -d "${PROJECT_ROOT}/.git" ]; then
  INSTALL_ROOT="${PROJECT_ROOT}"
  INSTALL_MODE="git-checkout"
else
  INSTALL_ROOT="${SHARE_DIR}"
  INSTALL_MODE="release-archive"
  rm -rf "${INSTALL_ROOT}/src" "${INSTALL_ROOT}/scripts" "${INSTALL_ROOT}/templates"
  mkdir -p "${INSTALL_ROOT}"
  cp -R "${PROJECT_ROOT}/src" "${INSTALL_ROOT}/src"
  [ -d "${PROJECT_ROOT}/scripts" ] && cp -R "${PROJECT_ROOT}/scripts" "${INSTALL_ROOT}/scripts"
  [ -d "${PROJECT_ROOT}/templates" ] && cp -R "${PROJECT_ROOT}/templates" "${INSTALL_ROOT}/templates"
  [ -f "${PROJECT_ROOT}/config.example.json" ] && cp "${PROJECT_ROOT}/config.example.json" "${INSTALL_ROOT}/config.example.json"
  [ -f "${PROJECT_ROOT}/README.md" ] && cp "${PROJECT_ROOT}/README.md" "${INSTALL_ROOT}/README.md"
  chmod +x "${INSTALL_ROOT}/scripts/"*.sh 2>/dev/null || true
fi

VERSION="$(PYTHONPATH="${INSTALL_ROOT}/src" "${PYTHON_BIN}" -c 'from codeleash import __version__; print(__version__)')"
echo "==> Installing CodeLeash v${VERSION} + LaunchAgent (mode: ${INSTALL_MODE}, zero-dependency)"
echo "    Runtime: ${INSTALL_ROOT}"
echo "    Python : ${PYTHON_BIN} ($(${PYTHON_BIN} --version))"

mkdir -p "${BIN_DIR}" "${CONFIG_DIR}" "${STATE_DIR}" "${LAUNCH_AGENTS_DIR}"

# Migrate legacy local-dev-mcp config/state safely on first CodeLeash install
if [ ! -f "${CONFIG_FILE}" ] && [ -f "${LEGACY_CONFIG_DIR}/config.json" ]; then
  cp "${LEGACY_CONFIG_DIR}/config.json" "${CONFIG_FILE}"
  echo "==> Migrated legacy config from ${LEGACY_CONFIG_DIR}/config.json -> ${CONFIG_FILE}"
fi
if [ ! -f "${CONFIG_DIR}/agent.token" ] && [ -f "${LEGACY_CONFIG_DIR}/agent.token" ]; then
  cp "${LEGACY_CONFIG_DIR}/agent.token" "${CONFIG_DIR}/agent.token"
  chmod 600 "${CONFIG_DIR}/agent.token" || true
  echo "==> Migrated legacy agent.token -> ${CONFIG_DIR}/agent.token"
fi
if [ -d "${LEGACY_STATE_DIR}" ]; then
  for sub in lessons feedback workflows quality_gate indexes jobs; do
    if [ -d "${LEGACY_STATE_DIR}/${sub}" ] && [ ! -e "${STATE_DIR}/${sub}" ]; then
      cp -R "${LEGACY_STATE_DIR}/${sub}" "${STATE_DIR}/${sub}"
      echo "==> Migrated legacy state/${sub} -> ${STATE_DIR}/${sub}"
    fi
  done
fi

cat > "${WRAPPER_BIN}" <<EOF
#!/usr/bin/env bash
export PYTHONPATH="${INSTALL_ROOT}/src\${PYTHONPATH:+:\$PYTHONPATH}"
exec "${PYTHON_BIN}" -m codeleash "\$@"
EOF
chmod +x "${WRAPPER_BIN}"
ln -sf "${WRAPPER_BIN}" "${CLI_ALIAS_BIN}"
ln -sf "${WRAPPER_BIN}" "${LEGACY_WRAPPER_BIN}"

cat > "${AGENT_BIN}" <<EOF
#!/usr/bin/env bash
export PYTHONPATH="${INSTALL_ROOT}/src\${PYTHONPATH:+:\$PYTHONPATH}"
exec "${PYTHON_BIN}" -m codeleash --agent "\$@"
EOF
chmod +x "${AGENT_BIN}"

echo "==> Installed wrappers:"
echo "    MCP server : ${WRAPPER_BIN} (alias: ${CLI_ALIAS_BIN})"
echo "    LaunchAgent: ${AGENT_BIN}"

if [ ! -f "${CONFIG_FILE}" ]; then
  cp "${INSTALL_ROOT}/config.example.json" "${CONFIG_FILE}"
  echo "==> Created default config at ${CONFIG_FILE}"
else
  echo "==> Keeping existing config at ${CONFIG_FILE}"
fi

# Ensure 256-bit local bearer token exists with 0600 permissions
"${WRAPPER_BIN}" --init-token

# Install macOS LaunchAgent so Xcode/CoreSimulatorService/Docker run outside Seatbelt sandbox
cat > "${PLIST_PATH}" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>${PLIST_LABEL}</string>
  <key>ProgramArguments</key>
  <array>
    <string>${AGENT_BIN}</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>ProcessType</key>
  <string>Interactive</string>
  <key>ThrottleInterval</key>
  <integer>5</integer>
  <key>SoftResourceLimits</key>
  <dict>
    <key>NumberOfFiles</key>
    <integer>4096</integer>
  </dict>
  <key>StandardOutPath</key>
  <string>${STATE_DIR}/agent.stdout.log</string>
  <key>StandardErrorPath</key>
  <string>${STATE_DIR}/agent.stderr.log</string>
  <key>EnvironmentVariables</key>
  <dict>
    <key>PATH</key>
    <string>/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin:/Applications/Docker.app/Contents/Resources/bin</string>
    <key>SSL_CERT_FILE</key>
    <string>/etc/ssl/cert.pem</string>
  </dict>
</dict>
</plist>
EOF

plutil -lint "${PLIST_PATH}"

echo "==> Loading LaunchAgent (${PLIST_LABEL})..."
USER_DOMAIN="gui/$(id -u)"
# Cleanly retire legacy com.localdevmcp.agent so it never conflicts on port 47821
if launchctl print "${USER_DOMAIN}/${LEGACY_PLIST_LABEL}" >/dev/null 2>&1 || [ -f "${LEGACY_PLIST_PATH}" ]; then
  echo "    Retiring legacy LaunchAgent (${LEGACY_PLIST_LABEL})..."
  launchctl bootout "${USER_DOMAIN}/${LEGACY_PLIST_LABEL}" >/dev/null 2>&1 || true
  launchctl bootout "${USER_DOMAIN}" "${LEGACY_PLIST_PATH}" >/dev/null 2>&1 || true
  rm -f "${LEGACY_PLIST_PATH}"
fi
launchctl bootout "${USER_DOMAIN}/${PLIST_LABEL}" >/dev/null 2>&1 || true
launchctl bootout "${USER_DOMAIN}" "${PLIST_PATH}" >/dev/null 2>&1 || true

# Wait for launchd to finish tearing down the previous instance (prevents Bootstrap failed: 5)
for _ in 1 2 3 4 5 6 7 8 9 10; do
  if ! launchctl print "${USER_DOMAIN}/${PLIST_LABEL}" >/dev/null 2>&1; then
    break
  fi
  sleep 0.3
done

launchctl enable "${USER_DOMAIN}/${PLIST_LABEL}" >/dev/null 2>&1 || true

BOOTSTRAPPED=0
for attempt in 1 2 3; do
  if launchctl bootstrap "${USER_DOMAIN}" "${PLIST_PATH}" 2>&1; then
    BOOTSTRAPPED=1
    break
  fi
  echo "    Retry ${attempt}/3: waiting for launchd domain ${USER_DOMAIN}..."
  launchctl bootout "${USER_DOMAIN}/${PLIST_LABEL}" >/dev/null 2>&1 || true
  sleep 1
done

if [ "${BOOTSTRAPPED}" -eq 1 ]; then
  launchctl kickstart -k "${USER_DOMAIN}/${PLIST_LABEL}" >/dev/null 2>&1 || true
else
  echo "WARNING: launchctl bootstrap failed for ${USER_DOMAIN}/${PLIST_LABEL}." >&2
  echo "         Wrappers are installed (${WRAPPER_BIN}). Try running manually:" >&2
  echo "         launchctl load -w '${PLIST_PATH}'" >&2
  if [ -f "${STATE_DIR}/agent.stderr.log" ]; then
    echo "--- Recent agent.stderr.log ---" >&2
    tail -n 20 "${STATE_DIR}/agent.stderr.log" >&2 || true
  fi
fi
sleep 1

if [ -d "${PROJECT_ROOT}/tests" ]; then
  echo ""
  echo "==> Running unit tests..."
  PYTHONPATH="${INSTALL_ROOT}/src" "${PYTHON_BIN}" -m unittest discover -s "${PROJECT_ROOT}/tests" -v
fi

echo ""
echo "==> Running environment & LaunchAgent check..."
"${WRAPPER_BIN}" --check || true

if [ "${BOOTSTRAPPED}" -eq 1 ]; then
  echo ""
  echo "==> Running live LaunchAgent cross-process job smoke test..."
  "${WRAPPER_BIN}" --smoke-test --cwd "${INSTALL_ROOT}"
fi

echo ""
echo "==> Gemini Local MCP Command:"
echo "    ${WRAPPER_BIN}"
