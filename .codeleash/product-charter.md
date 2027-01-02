# CodeLeash — Product & Operations Charter

## 1. Owner North Star & Business Goal
- **Primary outcome:** Make AI coding agents (Gemini, Claude, Cursor, Codex) build **product-driven, customer-driven, production-safe software** on macOS—not just pass local prompts.
- **Core differentiator:** Deterministic governance (Atomic Compliance Gate, Quality Gates, Pre-Mortem Critique, Multi-Lens Review, visual verification) with **zero external Python dependencies**.

## 2. Target Customer & UX Principles
- **Who uses this:** Indie founders, senior engineers, and multi-repo builders managing real shipped products (iOS, Chrome extensions, web apps, trading/backend services) via MCP clients.
- **Mental model rules:** Tool outputs must be concise, actionable, and token-efficient. Never require users to memorize internal flags; surface clear recovery hints on every error.
- **Critical unhappy paths:** MCP client ~60s RPC timeout, non-TTY LaunchAgent environment (missing `PATH`, `JAVA_HOME`, TLS certs), FD exhaustion, partial temp files, stale SQLite schemas after upgrade, and temporary MCP client disconnects.

## 3. Production & Day-2 Operational Reality
- **Runtime environment:** Local macOS MCP server (Python 3.9+ stdlib) paired with a persistent background LaunchAgent (`com.codeleash.agent`) + SQLite WAL state under `~/.local/state/codeleash/`.
- **Hard operational limits:** MCP client RPC timeout (~60s) -> long commands MUST run asynchronously via `JobManager` (`initial_wait_sec <= 10`, `job_status wait_sec <= 12`). All SQLite schema changes MUST be backward-compatible via idempotent `ALTER TABLE` migrations.
- **Deploy & rollback path:** PRs reviewed independently -> squash-merged to `main` only after owner approval -> `reload_server` hot-reloads MCP server in-place; LaunchAgent daemon updates via `bash scripts/install_mac.sh`.

## 4. Non-Negotiable Invariants ("Must Never Break")
1. **Zero external Python dependencies** (Python 3.9+ stdlib only).
2. **Fail-closed security boundaries:** Never edit outside `allowed_roots`, never expose secrets (always `redact_secrets`), never allow SSRF outside `localhost`/`127.0.0.1`/`::1` in `web_screenshot`, never force-push or push directly to `main`/`master`.
3. **Backward compatibility:** Existing MCP callers and legacy SQLite databases must keep working seamlessly after every upgrade.
4. **Honest verification:** Tests must verify real failure/edge behavior, never bypass Quality Gates or self-approve reviews.
