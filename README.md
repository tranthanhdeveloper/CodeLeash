# Local Dev MCP (`local-dev-mcp` v3.0)

Zero-dependency, modular **Model Context Protocol (MCP)** server for **macOS** that lets AI coding clients safely inspect, build, test, and control **Xcode / Swift**, **Docker / Docker Compose**, and **Node.js (npm / pnpm / yarn / bun)** projects inside approved folders — running natively on macOS without sandbox limitations.

## Architecture

```text
local-dev-mcp/
├── pyproject.toml
├── config.example.json
├── scripts/install_mac.sh
├── src/local_dev_mcp/
│   ├── cli.py              # CLI (--check, --init-config, --list-tools, server mode)
│   ├── config.py           # Fail-closed RootGuard, symlink check, secret redaction
│   ├── protocol.py         # MCP JSON-RPC 2.0 stdio (2025-11-25..2024-11-05)
│   ├── registry.py         # Declarative tool & resource registry with annotations
│   ├── runner.py           # Safe subprocess runner (shell=False, killpg, dir lock, audit log)
│   ├── services.py         # Background dev-server manager with ring-buffer logs & healthcheck
│   ├── resources.py        # Live MCP resources (dev://roots, docker://containers, xcode://simulators...)
│   └── tools/
│       ├── workspace.py    # Project detection, overview, find_files, read_file, grep_code, run_verify
│       ├── xcode.py        # Simulators, schemes, xcode_build, xcode_test (xcresulttool/xccov), swift_test
│       ├── docker.py       # Docker daemon/ps/logs/inspect, Compose up/down/restart/logs, docker_exec, build
│       ├── node.py         # Auto PM detection, node_info, scripts, test, lint/typecheck, install
│       └── processes.py    # Background service_start, service_list, service_logs, service_stop
└── tests/                  # Standard-library unittest suite
```

## Security Model (Fail-Closed)

- **Approved Folder Allowlist (`RootGuard`)**: Refuses to operate if `allowed_roots` is empty. Resolves `os.path.realpath()` on every directory, file, and path-like CLI argument to block symlink and `../` escapes.
- **No Shell Injection**: All commands execute with `shell=False` and validated argument arrays.
- **Secret Protection**: Redacts tokens/keys (`sk-...`, `ghp_...`, `AIza...`, `Bearer ...`, `PASSWORD=...`, etc.) in stdout, stderr, logs, and file reads; blocks reading `.env*` and private key files by default; `docker_inspect` exposes only env variable **names**, never values.
- **Destructive Action Guard**: `docker_compose_down` blocks `volumes: true` unless explicitly enabled in `config.json`.
- **Per-Directory Build Lock & Process-Group Cleanup**: Prevents Xcode `build.db` collisions, supports `notifications/cancelled` with `os.killpg`, and auto-stops background services on exit.
- **Audit Trail**: Every executed command is logged as JSONL to `~/.local/state/local-dev-mcp/audit.jsonl`.

## Quick Start on macOS

### 1. Run directly (Zero dependencies) or install

```bash
cd local-dev-mcp
chmod +x scripts/install_mac.sh
./scripts/install_mac.sh
```

Or run unit tests right away:

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

### 2. Configure Approved Folders

Edit `~/.config/local-dev-mcp/config.json`:

```json
{
  "allowed_roots": [
    "/Users/thanhtran/devs/LumaWake",
    "/Users/thanhtran/devs/my-node-docker-app"
  ],
  "developer_dir": "/Applications/Xcode.app/Contents/Developer",
  "allow_dotenv_read": false,
  "allow_docker_exec": true,
  "allow_docker_compose_down_volumes": false
}
```

Verify environment & detected binaries (`xcodebuild`, `docker`, `node`, `pnpm`, `rg`):

```bash
PYTHONPATH=src python3 -m local_dev_mcp --check
```

### 3. Register in Cursor / Claude Desktop / Gemini CLI

```json
{
  "mcpServers": {
    "local-dev-mcp": {
      "command": "/usr/bin/python3",
      "args": ["-m", "local_dev_mcp"],
      "env": {
        "PYTHONPATH": "/Users/thanhtran/devs/local-dev-mcp/src"
      }
    }
  }
}
```

## Tool Reference (34 Tools + 5 Live Resources)

- **Workspace & Code Context (7)**: `list_allowed_roots`, `detect_project`, `project_overview`, `find_files`, `read_file`, `grep_code`, `run_verify`
- **Xcode & Swift (6)**: `xcode_list_simulators`, `xcode_list_schemes`, `xcode_build`, `xcode_test`, `swift_test`, `xcode_simulator_control`
- **Docker & Compose (11)**: `docker_status`, `docker_ps`, `docker_logs`, `docker_inspect`, `docker_compose_ps`, `docker_compose_up`, `docker_compose_down`, `docker_compose_restart`, `docker_compose_logs`, `docker_exec`, `docker_build`
- **Node.js (6)**: `node_info`, `node_list_scripts`, `node_run_script`, `node_test`, `node_lint_typecheck`, `node_install`
- **Background Services (4)**: `service_start`, `service_list`, `service_logs`, `service_stop`
- **Live MCP Resources (5)**: `dev://roots`, `dev://services`, `dev://audit/recent`, `docker://containers`, `xcode://simulators`
