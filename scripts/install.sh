#!/usr/bin/env bash
set -euo pipefail

# Universal cross-platform installer for CodeLeash (macOS, Linux, WSL2).
# Zero external dependencies — pure Python 3.9+ stdlib.

OS_NAME="$(uname -s)"
PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

if [ "${OS_NAME}" = "Darwin" ]; then
  exec "${PROJECT_ROOT}/scripts/install_mac.sh" "$@"
fi

SHARE_DIR="${HOME}/.local/share/codeleash"
CONFIG_DIR="${HOME}/.config/codeleash"
CONFIG_FILE="${CONFIG_DIR}/config.json"
STATE_DIR="${HOME}/.local/state/codeleash"
BIN_DIR="${HOME}/.local/bin"
WRAPPER_BIN="${BIN_DIR}/codeleash-mcp"
CLI_ALIAS_BIN="${BIN_DIR}/codeleash"

if command -v python3 >/dev/null 2>&1; then
  PYTHON_BIN="$(command -v python3)"
else
  echo "ERROR: python3 (3.9+) is required but was not found on PATH." >&2
  exit 1
fi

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
echo "==> Installing CodeLeash v${VERSION} on ${OS_NAME} (mode: ${INSTALL_MODE}, zero-dependency)"
echo "    Runtime: ${INSTALL_ROOT}"
echo "    Python : ${PYTHON_BIN} ($(${PYTHON_BIN} --version))"

mkdir -p "${BIN_DIR}" "${CONFIG_DIR}" "${STATE_DIR}"

cat > "${WRAPPER_BIN}" <<EOF
#!/usr/bin/env bash
export PYTHONPATH="${INSTALL_ROOT}/src\${PYTHONPATH:+:\$PYTHONPATH}"
exec "${PYTHON_BIN}" -m codeleash "\$@"
EOF
chmod +x "${WRAPPER_BIN}"
ln -sf "${WRAPPER_BIN}" "${CLI_ALIAS_BIN}"

if [ ! -f "${CONFIG_FILE}" ]; then
  "${WRAPPER_BIN}" --init-config
else
  echo "==> Keeping existing config at ${CONFIG_FILE}"
fi

echo ""
echo "==> CodeLeash v${VERSION} installed!"
echo "    CLI / MCP : ${WRAPPER_BIN} (alias: ${CLI_ALIAS_BIN})"
echo ""
echo "Next steps:"
echo "  1. Approve a repo  : ${CLI_ALIAS_BIN} --add-root /path/to/your-repo"
echo "  2. Connect AI tool : ${CLI_ALIAS_BIN} --setup claude-code   # or cursor | codex | gemini | vscode | all"
echo "  3. Run in CI       : ${CLI_ALIAS_BIN} --ci-check /path/to/your-repo"
echo "  4. Web dashboard   : ${CLI_ALIAS_BIN} --dashboard"
