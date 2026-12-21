#!/usr/bin/env bash
set -euo pipefail

PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CONFIG_DIR="${HOME}/.config/local-dev-mcp"
CONFIG_FILE="${CONFIG_DIR}/config.json"
STATE_DIR="${HOME}/.local/state/local-dev-mcp"
BIN_DIR="${HOME}/.local/bin"
WRAPPER_BIN="${BIN_DIR}/local-dev-mcp"
AGENT_BIN="${BIN_DIR}/local-dev-agent"
PLIST_LABEL="com.localdevmcp.agent"
LAUNCH_AGENTS_DIR="${HOME}/Library/LaunchAgents"
PLIST_PATH="${LAUNCH_AGENTS_DIR}/${PLIST_LABEL}.plist"

# Pick the best available Python 3 (Homebrew > PATH > Apple /usr/bin/python3)
if [ -x "/opt/homebrew/bin/python3" ]; then
  PYTHON_BIN="/opt/homebrew/bin/python3"
elif command -v python3 >/dev/null 2>&1; then
  PYTHON_BIN="$(command -v python3)"
else
  PYTHON_BIN="/usr/bin/python3"
fi

VERSION="$(PYTHONPATH="${PROJECT_ROOT}/src" "${PYTHON_BIN}" -c 'from local_dev_mcp import __version__; print(__version__)')"
echo "==> Installing CodeLeash (local-dev-mcp) v${VERSION} + LaunchAgent (zero-dependency, offline-safe)"
echo "    Python: ${PYTHON_BIN} ($(${PYTHON_BIN} --version))"

mkdir -p "${BIN_DIR}" "${CONFIG_DIR}" "${STATE_DIR}" "${LAUNCH_AGENTS_DIR}"

cat > "${WRAPPER_BIN}" <<EOF
#!/usr/bin/env bash
export PYTHONPATH="${PROJECT_ROOT}/src\${PYTHONPATH:+:\$PYTHONPATH}"
exec "${PYTHON_BIN}" -m local_dev_mcp "\$@"
EOF
chmod +x "${WRAPPER_BIN}"

cat > "${AGENT_BIN}" <<EOF
#!/usr/bin/env bash
export PYTHONPATH="${PROJECT_ROOT}/src\${PYTHONPATH:+:\$PYTHONPATH}"
exec "${PYTHON_BIN}" -m local_dev_mcp --agent "\$@"
EOF
chmod +x "${AGENT_BIN}"

echo "==> Installed wrappers:"
echo "    MCP server : ${WRAPPER_BIN}"
echo "    LaunchAgent: ${AGENT_BIN}"

if [ ! -f "${CONFIG_FILE}" ]; then
  cp "${PROJECT_ROOT}/config.example.json" "${CONFIG_FILE}"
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
  <key>StandardOutPath</key>
  <string>${STATE_DIR}/agent.stdout.log</string>
  <key>StandardErrorPath</key>
  <string>${STATE_DIR}/agent.stderr.log</string>
  <key>EnvironmentVariables</key>
  <dict>
    <key>PATH</key>
    <string>/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin:/Applications/Docker.app/Contents/Resources/bin</string>
  </dict>
</dict>
</plist>
EOF

plutil -lint "${PLIST_PATH}"

echo "==> Loading LaunchAgent (${PLIST_LABEL})..."
USER_DOMAIN="gui/$(id -u)"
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

echo ""
echo "==> Running unit tests..."
PYTHONPATH="${PROJECT_ROOT}/src" "${PYTHON_BIN}" -m unittest discover -s "${PROJECT_ROOT}/tests" -v

echo ""
echo "==> Running environment & LaunchAgent check..."
"${WRAPPER_BIN}" --check || true

if [ "${BOOTSTRAPPED}" -eq 1 ]; then
  echo ""
  echo "==> Running live LaunchAgent cross-process job smoke test..."
  SMOKE_JOB_ID="$(PYTHONPATH="${PROJECT_ROOT}/src" "${PYTHON_BIN}" - "${PROJECT_ROOT}" <<'PYEOF'
import os, sys
from local_dev_mcp.agent import call_agent_job_start, check_agent_health
from local_dev_mcp.config import ServerConfig
from local_dev_mcp.guard import RootGuard

cfg = ServerConfig.load()
h = check_agent_health(cfg, timeout_sec=2.0)
if not (h.get('reachable') and h.get('ok')):
    raise SystemExit(f'LaunchAgent not healthy: {h}')
guard = RootGuard(cfg)
target_cwd = sys.argv[1]
try:
    guard.ensure_dir(target_cwd)
except Exception:
    target_cwd = next((os.path.expanduser(r) for r in cfg.allowed_roots if os.path.isdir(os.path.expanduser(r))), sys.argv[1])
res = call_agent_job_start(
    cfg,
    {'name': 'install-smoke', 'cmd': ['python3', '--version'], 'cwd': target_cwd, 'timeout_sec': 30, 'initial_wait_sec': 0},
    timeout_sec=15,
)
if not res.get('job_id'):
    raise SystemExit(f'LaunchAgent /jobs/start failed: {res}')
print(res['job_id'])
PYEOF
)"
  PYTHONPATH="${PROJECT_ROOT}/src" "${PYTHON_BIN}" - "${SMOKE_JOB_ID}" <<'PYEOF'
import sys
from local_dev_mcp.config import ServerConfig
from local_dev_mcp.jobs import JobManager

job_id = sys.argv[1]
cfg = ServerConfig.load()
jm = JobManager(cfg)
status = jm.status(job_id, wait_sec=5)
if status.get('status') != 'done' or status.get('exit_code') != 0:
    raise SystemExit(f'Cross-process job_status smoke test failed: {status}')
print(f'    Smoke test PASS: {job_id} recovered in fresh process (exit_code=0, backend={status.get("execution_backend")})')
PYEOF
fi

echo ""
echo "==> Gemini Local MCP Command:"
echo "    ${WRAPPER_BIN}"
