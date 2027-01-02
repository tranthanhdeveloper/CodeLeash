<div align="center">

# CodeLeash (`v4.4.0`)

**Turn Gemini Desktop, Claude Desktop, Claude Code, Codex, or Cursor into an Antigravity-grade Agentic Coding IDE — 100% local, zero dependencies, and a real fail-closed safety leash.**

[![Zero Dependencies](https://img.shields.io/badge/dependencies-zero%20(Python%203.9%2B%20stdlib)-brightgreen)](#60-second-quick-start-macos-linux-wsl2)
[![Platform](https://img.shields.io/badge/platform-macOS%20%C2%B7%20Linux%20%C2%B7%20WSL2%20%C2%B7%20CI-0071e3)](#60-second-quick-start-macos-linux-wsl2)
[![MCP Surface](https://img.shields.io/badge/MCP-117%20Tools%20(--profile%20auto)%20%C2%B7%2013%20Resources%20%C2%B7%205%20Prompts-6366f1)](#full-tool-resource--prompt-reference)
[![Tests](https://img.shields.io/badge/tests-240%2B%20passing-10b981)](#verified-benchmarks-v440)
[![License: MIT](https://img.shields.io/badge/license-MIT-lightgrey)](pyproject.toml)
[![Sponsor](https://img.shields.io/badge/Sponsor-%E2%9D%A4-ea4aaa?logo=githubsponsors)](https://github.com/sponsors/tranthanhdeveloper)

[Why CodeLeash?](#why-codeleash-prompts-beg-codeleash-enforces) · [Product-Driven Architecture](docs/PRODUCT_DRIVEN_ARCHITECTURE.md) · [Benchmarks](#verified-benchmarks-v440) · [Quick Start](#60-second-quick-start-macos-linux-wsl2) · [Run in CI](#run-in-linux-ci-github-actions) · [Sponsors](#sponsors)

</div>

---

You already have Gemini or Claude. **CodeLeash** turns it into an autonomous macOS engineering harness that remembers every repo's deploy rules across context compactions, enforces **independent subagent code review** before every push/PR, applies transactional multi-file patches with instant rollback, runs native **Xcode / iOS Simulator / Docker / Node.js** pipelines without timeouts, and visualizes every live workflow in a local **Mission Control** web dashboard — all in pure Python 3.9+ standard library for **$0 extra**.

*CodeLeash literally builds, reviews, tests, and ships itself from inside Gemini — and runs identically across **macOS, Linux, WSL2, and CI** with `--profile auto` to keep your agent's context window lean.*

## Sponsors

CodeLeash is **100% open-source and free to use**. If CodeLeash saves your team from broken AI PRs and wasted token loops, consider [sponsoring development](SPONSORS.md):

- **Individual Supporters & Insiders**: Early-access policy packs & priority triage — [Sponsor on GitHub](https://github.com/sponsors/tranthanhdeveloper)
- **Corporate Sponsors (Bronze / Silver / Gold)**: Put your brand in front of engineers using Claude Code, Cursor, Codex, and Gemini — see [SPONSORS.md](SPONSORS.md)

---

## Why CodeLeash? (Prompts Beg. CodeLeash Enforces.)

| Pain Point | Prompt-Only Rules (`CLAUDE.md` / `.cursorrules`) | **CodeLeash (Deterministic Enforcement)** |
| :--- | :--- | :--- |
| **Prompt-completion tunnel vision** | AI codes the literal prompt and misses customer UX & Day-2 ops | **Product & Ops Governance ([Architecture Doc](docs/PRODUCT_DRIVEN_ARCHITECTURE.md))**: auto-injects `.codeleash/product-charter.md`, enforces Pre-Mortem `critique_record`, and runs 3-lens Product/UX + Day-2 Ops + Security reviews |
| **Lost repo & deploy context** | AI forgets deploy rules after compaction or long chats | **4-Layer Per-Repo Context Engine** auto-bootstraps digest, glob-scoped rules, on-demand runbooks & SQLite repo memory — and **blocks** banned commands/paths fail-closed |
| **Rubber-stamped self-reviews** | Same agent writes code and says *"LGTM"* | **Mandatory Subagent Code Review Gate (ON by default)** blocks `git_push` & `github_pr_create`, rejects self-review, and auto-invalidates on any file edit |
| **Architecture & code drift** | AI bypasses guidelines on large multi-file edits | **Atomic Compliance Gate** checks syntax, banned APIs, boundaries, size limits & duplicates — auto-rolls back the entire batch on error |
| **Unverified commits & PRs** | AI commits or pushes without running tests | **Stateful Quality Gate** fingerprints the working tree in SQLite WAL and blocks commits/pushes/PRs until compliance & tests pass |
| **Xcode / iOS / Docker timeouts** | Sandboxed MCP blocks Simulator/Keychain or drops at ~30s | **Unsandboxed macOS LaunchAgent** survives client restarts and streams persistent async jobs cleanly |
| **Blind black-box execution** | No visibility into stuck steps or rework loops | **Mission Control Web UI (`codeleash --dashboard`)** shows live SVG DAGs, 4-phase Lifecycle Stepper, Per-Repo Guards, 14-day Bug/Rework Telemetry & Live Job Logs |
| **Repeating the same bugs** | Fresh chat repeats yesterday's mistakes | **Anti-Rot Bug Memory** injects anchored warnings on `read_file` & CI failures, and promotes lessons into permanent rules |
| **Extra subscription cost** | \$20–\$200/mo for another agentic IDE | **\$0** — MIT licensed, 0 external packages, 1-command install (`./scripts/install_mac.sh`) |

---

## Flagship Capabilities (`v4.4.0`)

### 1. Mission Control Web Dashboard (`codeleash --dashboard`)
Launch a zero-dependency local observability dashboard (`127.0.0.1:47822`, CSRF-protected) that runs **detached in the background** so you never have to keep a terminal open:
- **Live SVG Workflow & Task DAGs** with real-time auto-progression, progress bars, and `hard_gate` lock indicators.
- **4-Phase Lifecycle Stepper** (`Requirements Spec` → `Critique & Subagent Review` → `Code & Verify` → `Acceptance Gate`).
- **Per-Repo Context, Guards & Review Gate Panel** showing live memories, runbooks, scoped rules, operational guards, and gate status per repo.
- **14-Day Gate Telemetry & Tuning** measuring post-commit fixup rate, patch churn, test-fix loops, scope drift, and gate overhead with automated `tiered`/`strict` recommendations.
- **Smart Visibility-Aware Polling & O(1) Tail-Seek** — pauses when the tab is hidden, diffs DOM sections to prevent flicker, and tail-seeks large audit/job logs in constant memory.

```bash
codeleash --dashboard          # Starts detached background daemon & opens browser
codeleash --dashboard-status   # Check running PID, port, version & log path
codeleash --dashboard-stop     # Gracefully stop background daemon
```

### 2. 4-Layer Per-Repo Context Engine & Fail-Closed Operational Guards
Solves context loss and ignored deploy procedures across sessions and context compactions:
- **Layer 1 (Always-On Digest)**: Hierarchical `.codeleash/context.md`, `AGENTS.md`, `CLAUDE.md` — auto-injected on first tool call and re-injected automatically when context changes.
- **Layer 2 (Glob-Scoped Rules)**: `.codeleash/rules/*.md`, `.claude/rules/*.md`, `.cursor/rules/*.mdc` injected only when touching matching file globs or tools.
- **Layer 3 (On-Demand Runbooks)**: `.codeleash/runbooks/*.md` & `.claude/skills/*/SKILL.md` with `required_before_tools` enforcement (blocks deploy/push until the runbook is read in the current session).
- **Layer 4 (Durable Repo Memory + Operational Guards)**: SQLite-backed `repo_memory_*` + `.mcp-policy.json` `operational_guards` (`blocked_commands`, `protected_paths`, `required_preconditions`) enforced deterministically before execution.

### 3. Mandatory Independent Subagent Code Review Gate (ON by Default)
Enabled out-of-the-box for **all approved repositories** (no `.mcp-policy.json` required):
- Blocks `git_push` and `github_pr_create` until an **independent read-only subagent** audits the exact diff (`subagent_review_prepare` → spawn fresh reviewer → `subagent_review_record(reviewer_type="subagent")`).
- **Rejects self-review** (`reviewer_type="self"` fails with `SUBAGENT_REVIEW_REQUIRED`).
- **Fingerprint-bound**: editing even one line after approval automatically invalidates the review stamp.
- Opt-out per repo anytime via `"subagent_review_gate_overrides": { "/path/to/repo": "off" }` in `~/.config/codeleash/config.json` or `CODELEASH_SUBAGENT_REVIEW_GATE=off`.

### 4. Smart Tiered Lifecycle Gate, Atomic Batch Patching & Anti-Rot Bug Memory
- **Tiered Lifecycle Gate**: Zero friction on small 1–2 file fixes; enforces Requirements Spec, Technical Critique, and Acceptance Gate on complex multi-file changes.
- **Transactional Patching (`apply_batch_patch`)**: Up to 30 files validated in memory with automatic rollback on any compliance error, plus boilerplate-aware IDF duplicate detection.
- **Evidence-Based Bug Memory**: `record_bug_lesson` / `promote_lesson_to_policy` with mandatory `instead_do`, 60-day staleness pruning, regression test integrity checks, and Two-Sided Rule Gate.
- **Native macOS Power**: Unsandboxed LaunchAgent runs `xcodebuild`, iOS Simulators (`read_image` returns native MCP image blocks), `docker compose`, `git`, and `gh` without timeouts or Keychain prompts.

---

## Architecture

```mermaid
flowchart LR
    Client["Gemini / Claude / Codex / Cursor<br/>(MCP JSON-RPC 2.0 stdio)"] --> Server["CodeLeash MCP Server<br/>(101 Tools · 13 Resources · 5 Prompts)"]

    subgraph Gates["Fail-Closed Deterministic Enforcement"]
        direction TB
        Ctx["4-Layer Per-Repo Context Engine<br/>& Operational Guards"]
        Life["Smart Tiered Lifecycle Gate<br/>& Task DAG Engine"]
        Comp["Atomic Compliance Gate<br/>& Anti-Rot Bug Memory"]
        Rev["Independent Subagent Review Gate<br/>& Stateful Quality Gate (SQLite WAL)"]
    end

    Server --> Gates
    Gates --> Agent["Unsandboxed macOS LaunchAgent<br/>(127.0.0.1 · 256-bit Bearer Token)<br/>Xcode · Simulator · Docker · Git · gh"]
    Gates --> UI["Mission Control Web Dashboard<br/>(127.0.0.1:47822 · Background Daemon)<br/>Live SVG DAGs · Guards · 14d Telemetry"]
```

---

## Verified Benchmarks (`v4.4.0`)

Measured with `PYTHONPATH=src python3 scripts/benchmark.py --compare-logs` (pure Python stdlib, SQLite WAL, zero external packages):

| Deterministic Harness Operation | Median Latency | What It Protects Against |
| :--- | :---: | :--- |
| **Workflow 6-step cycle** (SQLite WAL) | **6.98 ms** | Stateless agents forgetting steps across turns |
| **Post-edit auto-format hook** (`P1`) | **29.29 ms** | Unformatted diffs tripping compliance checks |
| **2-retry escalation budget** (`P2`, 3 tx) | **2.19 ms** | Infinite AI test-fix loops burning API tokens |
| **Session trace auditor** (`P3`, 500 events) | **6.90 ms** | Hidden rework spirals and blind execution |
| **Policy freshness audit** (`P4`) | **0.03 ms** | Stale `.mcp-policy.json` paths and bloated docs |
| **Quality Gate fingerprint** | **45.48 ms** | Unverified commits or pushes after edits |
| **Hot reload (code + registry)** | **152.62 ms** | Dropping MCP connections while iterating |

---

## 60-Second Quick Start (macOS, Linux, WSL2)

### 1. Install (Zero Dependencies — Pure Python 3.9+)

```bash
git clone --depth 1 https://github.com/tranthanhdeveloper/CodeLeash.git
cd CodeLeash
./scripts/install.sh
```

> On **macOS**, `./scripts/install.sh` automatically sets up the unsandboxed LaunchAgent for native Xcode/Simulator/Docker support. On **Linux / WSL2**, it installs lightweight `~/.local/bin/codeleash` and `~/.local/bin/codeleash-mcp` wrappers with `agent_mode: "off"`.

### 2. Approve Your Repo & Generate Lean Client Config (`--profile auto`)

Avoid context-window bloat: `--setup` defaults to `--profile auto`, loading only the toolsets relevant to your repository stack:

```bash
~/.local/bin/codeleash --add-root /path/to/MyProject
~/.local/bin/codeleash --setup claude-code   # or: cursor | codex | gemini | vscode | all
~/.local/bin/codeleash --check
```

### Run in Linux CI (GitHub Actions)

Run CodeLeash's deterministic compliance + policy freshness gate headlessly in CI without any MCP client or daemon:

```bash
~/.local/bin/codeleash --ci-check .
~/.local/bin/codeleash --ci-check . --json --fail-on-stale-policy
```

Copy [`templates/github-actions-codeleash.yml`](templates/github-actions-codeleash.yml) into `.github/workflows/codeleash-ci.yml` for a 1-minute GitHub Actions setup.

Optional `~/.config/codeleash/config.json` customization:

```json
{
  "allowed_roots": [
    "/path/to/MyProject",
    "/path/to/CodeLeash"
  ],
  "developer_dir": "/Applications/Xcode.app/Contents/Developer",
  "lifecycle_gate": "tiered",
  "subagent_review_gate": "on",
  "subagent_review_gate_overrides": {},
  "allow_dotenv_read": false,
  "allow_docker_exec": true,
  "allow_docker_compose_down_volumes": false
}
```

### 3. Connect Your AI Client

- **Gemini CLI / Desktop** (`~/.gemini/settings.json`), **Claude Desktop**, **Cursor**, or **ChatGPT Desktop**:
  ```json
  {
    "mcpServers": {
      "codeleash": {
        "command": "/Users/<your-username>/.local/bin/codeleash-mcp"
      }
    }
  }
  ```
- **Claude Code**: `claude mcp add codeleash -- ~/.local/bin/codeleash-mcp`
- **OpenAI Codex CLI**: `codex mcp add codeleash -- ~/.local/bin/codeleash-mcp`

### 4. Launch Mission Control & Run Tests

```bash
~/.local/bin/codeleash --dashboard
PYTHONPATH=src python3 -m unittest discover -s tests -v
PYTHONPATH=src python3 scripts/benchmark.py
```

To stop or uninstall the LaunchAgent: `./scripts/uninstall_agent.sh`.

---

## Security Model (Fail-Closed)

- **Strict `RootGuard`**: Refuses to run with empty `allowed_roots`; resolves `os.path.realpath()` on all paths and CLI arguments to block symlink and `../` traversal.
- **No Shell Injection**: Every command runs with `shell=False`, validated argument arrays, per-directory build locks, and `os.killpg` process-group cleanup.
- **Authenticated Loopback Daemon**: Localhost HTTP LaunchAgent secured with a `0600` 256-bit bearer token and strict binary allowlist; Mission Control dashboard uses per-instance CSRF tokens on all POST actions.
- **Secret Protection**: Redacts tokens/keys (`sk-...`, `ghp_...`, `AIza...`, `Bearer ...`, `PASSWORD=...`, etc.) across stdout, stderr, logs, and file reads; blocks `.env*` and private keys by default; `docker_inspect` exposes env variable **names** only.
- **Destructive Action Guards**: Hard-blocks `git_push` to `main`/`master`, `--force`, `--no-verify`, `--delete`, already-`MERGED` PR branches, and `docker_compose_down(volumes=true)` unless explicitly enabled. Every mutation is audited to `~/.local/state/codeleash/audit.jsonl`.

---

## Full Tool, Resource & Prompt Reference

<details>
<summary><strong>Explore all 101 Tools · 13 Live Resources · 5 Built-in Prompts</strong> (click to expand)</summary>

- **Per-Repo Context, Runbooks & Subagent Review (8)**: `repo_context_get`, `repo_memory_upsert`, `repo_memory_list`, `repo_memory_delete`, `repo_runbook_list`, `repo_runbook_get`, `subagent_review_prepare`, `subagent_review_record`
- **Workspace & Verification (8)**: `list_allowed_roots`, `detect_project`, `project_overview`, `find_files`, `read_file`, `read_image`, `grep_code`, `run_verify`
- **Code Intelligence (3)**: `get_file_outline`, `find_reusable`, `get_symbol_impact`
- **Compliance & Policy (3)**: `check_compliance`, `list_policies`, `init_policy`
- **Surgical Editor & Safe Git (9)**: `apply_patch`, `apply_batch_patch`, `rollback_checkpoint`, `git_inspect`, `git_checkout`, `git_pull`, `git_commit`, `git_mv`, `git_push`
- **GitHub Workflow (12)**: `github_auth_status`, `github_repo_info`, `github_pr_list`, `github_pr_view`, `github_pr_diff`, `github_pr_create`, `github_pr_comment`, `github_pr_merge`, `github_ci_status`, `github_issue_list`, `github_issue_view`, `github_issue_create`
- **Lifecycle, Workflows, DAGs, Grounding & Tasks (15+)**: `workflow_start`, `workflow_advance`, `workflow_status`, `plan_validate`, `spec_upsert`, `critique_record`, `acceptance_check`, `lifecycle_status`, `gate_telemetry`, `conversation_upsert`, `conversation_list`, `conversation_get`, `task_upsert`, `task_list`, `worktree_*`
- **Anti-Rot Bug Memory (3)**: `record_bug_lesson`, `search_bug_lessons`, `promote_lesson_to_policy`
- **Async Background Jobs & Pipelines (5)**: `job_start`, `job_status`, `job_cancel`, `job_list`, `verify_pipeline`
- **Xcode & Swift (6)**: `xcode_list_simulators`, `xcode_list_schemes`, `xcode_build`, `xcode_test`, `swift_test`, `xcode_simulator_control`
- **Docker & Compose (11)**: `docker_status`, `docker_ps`, `docker_logs`, `docker_inspect`, `docker_compose_ps`, `docker_compose_up`, `docker_compose_down`, `docker_compose_restart`, `docker_compose_logs`, `docker_exec`, `docker_build`
- **Node.js (6)**: `node_info`, `node_list_scripts`, `node_run_script`, `node_test`, `node_lint_typecheck`, `node_install`
- **Background Services, Feedback & Hot Reload (8)**: `service_start`, `service_list`, `service_logs`, `service_stop`, `submit_tool_feedback`, `review_tool_feedback`, `update_feedback_status`, `reload_server`
- **Live MCP Resources (13)**: `dev://roots`, `dev://services`, `dev://audit/recent`, `dev://feedback/open`, `dev://workflows/active`, `dev://quality/status`, `dev://lessons/active`, `dev://repo/context`, `dev://telemetry/gates`, `docker://containers`, `xcode://simulators`, `github://prs/open`, `dev://dashboard/status`
- **Built-in MCP Prompts (5)**: `implement_with_compliance`, `review_changes`, `fix_failing_tests`, `review_mcp_feedback`, `independent_subagent_review`

</details>

---

## Contributing & Community

Have a policy preset for your stack (SwiftUI, Next.js, Go, Rust, FastAPI), a new operational guard idea, or a feature request?
- 🐛 **[Open an Issue](https://github.com/tranthanhdeveloper/CodeLeash/issues)** to report bugs or propose new fail-closed gates.
- 🔧 **Submit a PR** — remember CodeLeash enforces zero external dependencies (Python 3.9+ stdlib only) and full `unittest` coverage.
- ⭐ **Star this repository** if CodeLeash stopped a broken push, caught a regression, or replaced a paid agentic IDE in your daily workflow.
- ❤️ **[Sponsor on GitHub](https://github.com/sponsors/tranthanhdeveloper)** to support ongoing macOS/Xcode/Docker compatibility and new Mission Control capabilities.
