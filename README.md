# CodeLeash (`v4.4.0`)

[![Zero Dependencies](https://img.shields.io/badge/dependencies-zero%20(Python%203.9%2B%20stdlib)-brightgreen)](#quick-start-on-macos)
[![Platform](https://img.shields.io/badge/platform-macOS%20LaunchAgent-blue)](#architecture)
[![MCP Tools](https://img.shields.io/badge/MCP-83%20Tools%20%C2%B7%2011%20Resources%20%C2%B7%204%20Prompts-purple)](#tool-resource--prompt-reference-83-tools--11-resources--4-prompts)
[![License: MIT](https://img.shields.io/badge/license-MIT-lightgrey)](pyproject.toml)
[![Sponsor](https://img.shields.io/badge/Sponsor-%E2%9D%A4-ea4aaa?logo=githubsponsors)](https://github.com/sponsors/tranthanhdeveloper)

> **Turn Gemini Desktop (or Claude Desktop / any MCP client) into an Antigravity-grade Agentic Coding IDE — for $0 extra, zero dependencies, and a real safety leash.**

You already have Gemini or Claude. **CodeLeash** turns it into an autonomous macOS engineering harness that plans and tracks tasks across sessions, applies transactional multi-file patches, runs native **Xcode / iOS Simulator / Docker / Node.js** pipelines without timeouts, and ships clean GitHub PRs — while **enforcing** architecture boundaries, test gates, and Git safety in code instead of begging the model in prompts. *CodeLeash literally builds, tests, and ships itself from inside Gemini.*

### Why CodeLeash? (Prompts Beg. CodeLeash Enforces.)

| Pain Point | Prompt-Only Rules (`CLAUDE.md` / `.cursorrules`) | **CodeLeash** |
| :--- | :--- | :--- |
| **Architecture & code rules** | AI forgets or bypasses rules on big edits | **Atomic Compliance Gate** validates syntax, banned APIs, boundaries, size limits & duplicates — auto-rolls back the entire batch on error |
| **Unverified commits & PRs** | AI commits/pushes without running tests | **Stateful Quality Gate** fingerprints the working tree and blocks `git_commit`, `git_push`, and `github_pr_create` until checks & tests pass |
| **Xcode / iOS / Docker timeouts** | Sandboxed MCP blocks Simulator/Keychain or times out at ~20–60s | **Persistent macOS LaunchAgent** runs outside Seatbelt sandbox, survives client restarts, and clamps poll waits so `job_id` is never lost |
| **Visual UI iteration** | Blind text-only edits | **Native MCP Image Blocks** (`read_image` + `xcode_simulator_control` screenshots) let Gemini/Claude inspect real UI directly |
| **Repeating the same bugs** | Fresh chat forgets past failures | **Anti-Rot Bug Memory** injects anchored warnings on `read_file` & CI failures, and promotes lessons into permanent compliance rules |
| **Extra subscription cost** | $20–$200/mo for another agentic IDE | **$0** — MIT licensed, 100% Python 3.9+ stdlib, 1-command install (`./scripts/install_mac.sh`) |

> **Compatibility note**: CodeLeash uses unified `codeleash` / `codeleash-mcp` commands, `~/.config/codeleash`, `~/.local/state/codeleash`, and LaunchAgent label `com.codeleash.agent`. Running `./scripts/install_mac.sh` automatically migrates existing legacy `local-dev-mcp` config/state/LaunchAgent and installs a compatibility symlink so existing MCP client entries keep working seamlessly.

## Key Capabilities (v4.4.0)

- **Dynamic Task DAG, Deterministic Stop-Gates & Grounded Pre-Flight (v4.4)**: Upgrades `workflow_start`, `workflow_advance`, and `task_upsert` with `mode="dag"`, `depends_on` cycle detection, `ready_steps`/`ready_task_ids` scheduling, `soft` vs `hard_gate` skip guards (auditable `skip_reason`), **Deterministic Stop-Gates** (`done_when`: `compliance_pass`, `tests_pass`, `quality_gate_pass` tied to live workspace fingerprints), **Adaptive Replan** after 2 consecutive failures, and read-only `plan_validate` (grounding planned tasks against real files, `get_symbol_impact`, `.mcp-policy.json`, and Anti-Rot Bug Memory). Adds MCP `2026-07-28` `server/discover` alongside `initialize` (`2025-11-25`) and automated cross-client schema/annotation compatibility tests for **Gemini, Claude, and ChatGPT/Codex**.

- **Deterministic Compliance, Boilerplate-Aware Deduplication & Multi-Stage Pipelines (v4.3)**: Adds declarative `size_limits` (`max_file_lines`, `max_function_lines`), `exclude_globs` on `banned_calls`/`architecture_boundaries`, language-agnostic SQLite IDF boilerplate filtering in `duplicate_check` (while preventing `check_duplicates=false` from bypassing Quality Gate), `reusable_hints` on new files in `apply_patch`, declarative `repo_checks` (plus `.swiftlint.yml` auto-detection and `swiftlint`/`golangci-lint`/`ktlint` allowlisting), fail-closed `github_pr_merge`, and declarative multi-stage `verify_pipeline` with guaranteed `finally` cleanup hooks.

- **Safe Git Workflow & Native MCP Image Reading (v4.2)**: `git_checkout`, `git_pull` (defaulting to `--ff-only`), and scoped `git_commit` route through the unsandboxed LaunchAgent so SSH keys, hooks, index hygiene, and the Stateful Quality Gate work seamlessly; `read_image` safely inspects `.png`/`.jpg`/`.jpeg`/`.webp` files inside `allowed_roots` (magic-byte + dimension validation, 5MB cap, optional zero-dep macOS `sips` resize) and returns native MCP `image` content blocks.
- **Persistent Async Jobs & CLI Root Management (v4.1.2–v4.2)**: Long-running builds/tests persist via LaunchAgent `/jobs/*` endpoints and atomic disk state (`~/.local/state/codeleash/jobs/`), surviving MCP stdio process restarts; manage approved folders and live daemon verification from the CLI with `--add-root`, `--remove-root`, `--list-roots`, and `--smoke-test`.

- **GitHub Workflow Toolset (v4.1)**: 11 `gh` CLI-powered tools (`github_pr_*`, `github_issue_*`, `github_ci_status`, `github_repo_info`, `github_auth_status`) + `github://prs/open` resource. Enforces Stateful Quality Gate and protected-branch blocks on `github_pr_create`, strips lockfile noise from `github_pr_diff`, and parses failed Actions logs through `failure_parser.py` + Déjà Vu bug memory.
- **Atomic Single & Multi-File Patching**: `apply_patch` and `apply_batch_patch` (up to 30 files) validate edits in memory, save a single checkpoint, run the cross-file **Atomic Compliance Gate** (syntax, banned calls/imports, architecture boundaries, duplicate detection), and automatically roll back on any error-level violation.
- **Stateful Quality Gate**: `check_compliance`, `run_verify`, and `job_status` automatically stamp a deterministic workspace fingerprint (filtering build/cache noise like `__pycache__` and `.DS_Store`) in SQLite WAL. `git_push` blocks pushing unverified or stale workspaces and branches whose GitHub PR is already `MERGED` (unless explicitly overridden), while hard-blocking protected branches (`main`/`master`), `--force`, and `--no-verify`.
- **Evidence-Based Anti-Rot Bug Memory (v4.0)**: `record_bug_lesson`, `search_bug_lessons`, and `promote_lesson_to_policy` store anchored bug lessons with mandatory `instead_do` alternatives and automatic 60-day TTL / deleted-file staleness pruning. `read_file` injects targeted `past_bug_warnings`, `run_verify`/`job_status` detect Déjà Vu error matches, `apply_patch`/`apply_batch_patch` guard regression tests against deleted tests or weakened assertions, and regex promotion enforces a **Two-Sided Rule Gate** (`bad_example` must match, `good_example` must not).
- **Incremental Code Intelligence**: SQLite Schema v2 (`FTS5` + inverted shingle index + named import graph) powers sub-millisecond `find_duplicates`, `find_reusable`, `get_file_outline`, and `get_symbol_impact`.
- **Structured Multi-Runner Failure Parser**: Extracts structured `file:line` failures from `pytest`, `unittest`, `ruff`, `mypy`, `tsc`, `jest`/`vitest`, `xcodebuild`/`xctest`, `go test`, and `cargo` logs.
- **Agentic Workflow Engine & Async Jobs**: Persistent multi-step workflows (`implement`, `bugfix`, `review`, `custom`) emit `next_action` directives with built-in circuit breakers; `job_start`/`job_status` run long builds/tests asynchronously under the ~60s MCP client timeout.
- **Atomic Hot Reload**: `reload_server`, `SIGHUP`, or `--watch` pre-flight syntax-checks and reloads stateless modules + `config.json` without dropping the MCP stdio connection or stopping running services/jobs.

## Architecture

```text
CodeLeash/
├── pyproject.toml
├── config.example.json
├── templates/                      # Starter .mcp-policy.json presets (iOS MVVM, React/Next, Microservices)
├── scripts/
│   ├── install_mac.sh              # Installs ~/.local/bin wrappers, LaunchAgent, runs tests, --check & --smoke-test
│   ├── uninstall_agent.sh          # Cleanly stops and removes com.codeleash.agent
│   └── benchmark.py                # Reproducible performance & accuracy benchmark suite
├── src/codeleash/
│   ├── cli.py                      # CLI (--check, --diagnose, --smoke-test, --add-root/--remove-root/--list-roots, --agent, --watch)
│   ├── config.py                   # Fail-closed RootGuard, symlink check, secret redaction
│   ├── protocol.py                 # MCP JSON-RPC 2.0 stdio (2025-11-25..2024-11-05) + native image blocks
│   ├── registry.py                 # Declarative tool, resource, and prompt registry
│   ├── agent.py                    # Unsandboxed localhost LaunchAgent daemon (256-bit bearer token)
│   ├── runner.py                   # Safe subprocess runner (shell=False, killpg, dir lock, audit log)
│   ├── reloader.py                 # Atomic pre-flight hot reloader & --watch file poller
│   ├── lexer.py                    # Line-preserving multi-language lexer (Py/TS/JS/Swift/Go/Rust)
│   ├── indexer.py                  # Incremental SQLite v2 indexer (FTS5, inverted shingles, imports)
│   ├── policy.py                   # Hierarchical .mcp-policy.json merger & single-pass compliance engine
│   ├── failure_parser.py           # Structured multi-runner test/lint failure extractor
│   ├── quality_gate.py             # Stateful workspace-fingerprint quality gate (SQLite WAL)
│   ├── lessons.py                  # Anti-rot bug memory, Two-Sided Rule Gate & test integrity check
│   ├── workflow.py                 # Persistent agentic workflow engine & circuit breaker
│   ├── feedback.py                 # Structured AI tool feedback store with secret redaction
│   ├── jobs.py                     # Async background job manager (build/test runners)
│   ├── services.py                 # Background dev-server manager with ring-buffer logs & healthcheck
│   ├── resources.py                # 11 live MCP resources (dev://*, docker://*, xcode://*, github://*)
│   ├── prompts.py                  # 4 built-in MCP workflow prompts
│   └── tools/                      # 14 modular tool packs (82 tools total)
│       ├── workspace.py            # Roots, stack detection, overview, find/read/read_image/grep, run_verify
│       ├── code_intel.py           # Outline, find_reusable, get_symbol_impact
│       ├── compliance.py           # check_compliance, list_policies, init_policy
│       ├── editor.py               # apply_patch, apply_batch_patch, rollback_checkpoint, git_inspect/checkout/pull/commit/mv/push
│       ├── github.py               # 12 GitHub PR, Merge, Issue, Comment & CI tools via gh CLI
│       ├── lessons.py              # record_bug_lesson, search_bug_lessons, promote_lesson_to_policy
│       ├── workflow.py             # workflow_*, conversation_*, task_* orchestration
│       ├── jobs.py                 # job_start, job_status, job_cancel, job_list, verify_pipeline
│       ├── feedback.py             # submit_tool_feedback, review_tool_feedback, update_feedback_status
│       ├── reload.py               # reload_server
│       ├── xcode.py                # Simulators, schemes, xcode_build, xcode_test, swift_test
│       ├── docker.py               # Docker & Docker Compose lifecycle, logs, inspect, exec, build
│       ├── node.py                 # Auto PM detection, scripts, test, lint/typecheck, install
│       └── processes.py            # Background service_start, service_list, service_logs, service_stop
└── tests/                          # Standard-library unittest suite (120 tests across 19 modules)
```

## Security Model (Fail-Closed)

- **Approved Folder Allowlist (`RootGuard`)**: Refuses to operate if `allowed_roots` is empty. Resolves `os.path.realpath()` on every directory, file, and path-like CLI argument to block symlink and `../` escapes.
- **No Shell Injection**: All commands execute with `shell=False` and validated argument arrays.
- **Authenticated LaunchAgent**: Localhost HTTP daemon secured by a `0600` 256-bit bearer token and strict binary allowlist so Xcode, CoreSimulatorService, Docker, and Git run cleanly outside Seatbelt sandboxes.
- **Secret Protection**: Redacts tokens/keys (`sk-...`, `ghp_...`, `AIza...`, `Bearer ...`, `PASSWORD=...`, etc.) in stdout, stderr, logs, feedback, and file reads; blocks reading `.env*` and private key files by default; `docker_inspect` exposes only env variable **names**, never values.
- **Destructive Action Guards**: `docker_compose_down` blocks `volumes: true` unless explicitly enabled; `git_push` hard-blocks `main`/`master`, `--force`, `--no-verify`, `--delete`, `--mirror`, raw URLs, unverified workspaces, and branches with already-`MERGED` GitHub PRs; `git_checkout`/`git_pull`/`git_commit` enforce clean/ff-only defaults and block destructive flags; `--add-root` rejects overly broad roots (`/`, `/System`, `$HOME`).
- **Per-Directory Build Lock & Process-Group Cleanup**: Prevents Xcode `build.db` collisions, supports `notifications/cancelled` with `os.killpg`, and auto-stops background services on exit.
- **Audit Trail**: Every executed command and mutation is logged as JSONL to `~/.local/state/codeleash/audit.jsonl`.

## Quick Start on macOS

### 1. Install Wrappers & LaunchAgent (Zero Dependencies)

```bash
cd /path/to/CodeLeash
chmod +x scripts/install_mac.sh
./scripts/install_mac.sh
```

Run unit tests or benchmarks directly:

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
PYTHONPATH=src python3 scripts/benchmark.py
```

### 2. Configure Approved Folders

Add, list, or remove approved project folders persistently from the CLI (atomic writes to `~/.config/codeleash/config.json`, rejecting overly broad paths like `/` or `$HOME`):

```bash
~/.local/bin/codeleash-mcp --add-root /path/to/MyProject
~/.local/bin/codeleash-mcp --list-roots
~/.local/bin/codeleash-mcp --remove-root /path/to/OldProject
```

Or edit `~/.config/codeleash/config.json` directly:

```json
{
  "allowed_roots": [
    "/path/to/MyProject",
    "/path/to/CodeLeash"
  ],
  "developer_dir": "/Applications/Xcode.app/Contents/Developer",
  "allow_dotenv_read": false,
  "allow_docker_exec": true,
  "allow_docker_compose_down_volumes": false
}
```

Verify environment, LaunchAgent health, detected binaries (`git`, `gh`, `xcodebuild`, `docker`, `node`, `pnpm`, `rg`), and cross-process async job recovery:

```bash
~/.local/bin/codeleash-mcp --check
~/.local/bin/codeleash-mcp --smoke-test
~/.local/bin/codeleash-mcp --diagnose
```

### 3. Register in Gemini / Claude / ChatGPT / Codex / Cursor

**Gemini CLI** (`~/.gemini/settings.json`), **Claude Desktop**, **Cursor**, or **ChatGPT Desktop** (Settings → MCP Servers → STDIO):

```json
{
  "mcpServers": {
    "codeleash": {
      "command": "/Users/<your-username>/.local/bin/codeleash-mcp"
    }
  }
}
```

**Claude Code** (1-command CLI registration):

```bash
claude mcp add codeleash -- ~/.local/bin/codeleash-mcp
```

**OpenAI Codex CLI** (1-command CLI registration):

```bash
codex mcp add codeleash -- ~/.local/bin/codeleash-mcp
```

Or run directly from source:

```json
{
  "mcpServers": {
    "codeleash": {
      "command": "/usr/bin/python3",
      "args": ["-m", "codeleash"],
      "env": {
        "PYTHONPATH": "/path/to/CodeLeash/src"
      }
    }
  }
}
```

### 4. Stop / Uninstall LaunchAgent

```bash
./scripts/uninstall_agent.sh
```

## Tool, Resource & Prompt Reference (83 Tools · 11 Resources · 4 Prompts)

- **Workspace & Verification (8)**: `list_allowed_roots`, `detect_project`, `project_overview`, `find_files`, `read_file`, `read_image`, `grep_code`, `run_verify`
- **Code Intelligence (3)**: `get_file_outline`, `find_reusable`, `get_symbol_impact`
- **Compliance & Policy (3)**: `check_compliance`, `list_policies`, `init_policy`
- **Surgical Editor & Safe Git (9)**: `apply_patch`, `apply_batch_patch`, `rollback_checkpoint`, `git_inspect`, `git_checkout`, `git_pull`, `git_commit`, `git_mv`, `git_push`
- **GitHub Workflow (12)**: `github_auth_status`, `github_repo_info`, `github_pr_list`, `github_pr_view`, `github_pr_diff`, `github_pr_create`, `github_pr_comment`, `github_pr_merge`, `github_ci_status`, `github_issue_list`, `github_issue_view`, `github_issue_create`
- **Anti-Rot Bug Memory (3)**: `record_bug_lesson`, `search_bug_lessons`, `promote_lesson_to_policy`
- **Agentic Workflows, DAGs, Grounding & Tasks (9)**: `workflow_start`, `workflow_advance`, `workflow_status`, `plan_validate`, `conversation_upsert`, `conversation_list`, `conversation_get`, `task_upsert`, `task_list`
- **Async Background Jobs & Pipelines (5)**: `job_start`, `job_status`, `job_cancel`, `job_list`, `verify_pipeline`
- **AI Tool Feedback (3)**: `submit_tool_feedback`, `review_tool_feedback`, `update_feedback_status`
- **Hot Reload (1)**: `reload_server`
- **Xcode & Swift (6)**: `xcode_list_simulators`, `xcode_list_schemes`, `xcode_build`, `xcode_test`, `swift_test`, `xcode_simulator_control`
- **Docker & Compose (11)**: `docker_status`, `docker_ps`, `docker_logs`, `docker_inspect`, `docker_compose_ps`, `docker_compose_up`, `docker_compose_down`, `docker_compose_restart`, `docker_compose_logs`, `docker_exec`, `docker_build`
- **Node.js (6)**: `node_info`, `node_list_scripts`, `node_run_script`, `node_test`, `node_lint_typecheck`, `node_install`
- **Background Services (4)**: `service_start`, `service_list`, `service_logs`, `service_stop`
- **Live MCP Resources (10)**: `dev://roots`, `dev://services`, `dev://audit/recent`, `dev://feedback/open`, `dev://workflows/active`, `dev://quality/status`, `dev://lessons/active`, `docker://containers`, `xcode://simulators`, `github://prs/open`
- **Built-in MCP Prompts (4)**: `implement_with_compliance`, `review_changes`, `fix_failing_tests`, `review_mcp_feedback`

## Support CodeLeash

CodeLeash is built and maintained as a zero-dependency open-source project because I wanted Gemini and Claude to code autonomously on real macOS/iOS/Docker repos without bypassing rules, breaking git history, or requiring another $20+/mo IDE subscription.

If CodeLeash saves you time, stops a broken push, or replaces a paid agentic wrapper in your daily workflow:
- ⭐ **Star the repository** so more macOS & MCP developers can discover it.
- ❤️ **[Sponsor on GitHub](https://github.com/sponsors/tranthanhdeveloper)** to support ongoing maintenance, new presets, and macOS/Xcode/Docker compatibility updates.
