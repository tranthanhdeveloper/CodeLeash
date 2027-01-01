"""CLI entrypoint for CodeLeash MCP server, LaunchAgent daemon, and diagnostics."""

from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
from pathlib import Path
from typing import Any, Optional, Sequence

from . import PLIST_LABEL, SERVER_NAME, __version__
from .agent import call_agent_job_start, check_agent_health, serve_agent
from .config import (
    DEFAULT_CONFIG_PATH,
    RootGuard,
    ServerConfig,
    build_macos_path,
    get_or_create_agent_token,
    load_config,
    redact_secrets,
)
from .jobs import JobManager
from .prompts import register_all_prompts
from .protocol import MCPServer
from .registry import Registry
from .resources import register_all_resources
from .tools import register_all_tools


def build_registry() -> Registry:
    registry = Registry()
    register_all_tools(registry)
    register_all_resources(registry)
    register_all_prompts(registry)
    return registry


def _cmd_check(config_path: Optional[str], roots: Optional[list[str]]) -> int:
    cfg = load_config(config_path_override=config_path, cli_roots=roots)
    enriched_path = build_macos_path(cfg.extra_paths)
    bins = {
        name: shutil.which(name, path=enriched_path)
        for name in ("git", "gh", "xcodebuild", "xcrun", "swift", "docker", "node", "npm", "pnpm", "yarn", "bun", "rg")
    }
    agent_info = check_agent_health(cfg, timeout_sec=1.0)
    report = {
        "server": SERVER_NAME,
        "version": __version__,
        "python": sys.version.split()[0],
        "config_path": str(cfg.config_path),
        "config_exists": cfg.config_path.is_file(),
        "allowed_roots": cfg.allowed_roots,
        "developer_dir": cfg.developer_dir,
        "audit_log_path": str(cfg.audit_log_path),
        "agent": {
            "mode": cfg.agent_mode,
            "url": cfg.agent_url,
            "token_exists": cfg.agent_token_path.is_file(),
            **agent_info,
        },
        "binaries": bins,
    }
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return 0 if cfg.allowed_roots else 1


def _cmd_init_config(config_path: Optional[str], roots: Optional[list[str]]) -> int:
    target = Path(config_path or DEFAULT_CONFIG_PATH).expanduser()
    target.parent.mkdir(parents=True, exist_ok=True)
    if target.exists():
        print(f"Config already exists at: {target}", file=sys.stderr)
        return 1
    is_macos = sys.platform == "darwin"
    template = {
        "allowed_roots": roots or [str(Path.home() / "devs")],
        "developer_dir": "/Applications/Xcode.app/Contents/Developer" if is_macos else None,
        "extra_paths": [],
        "allow_dotenv_read": False,
        "allow_docker_exec": True,
        "allow_docker_compose_down_volumes": False,
        "max_timeout_sec": 900,
        "max_concurrent_services": 5,
        "agent_mode": "auto" if is_macos else "off",
        "agent_port": 47821,
    }
    target.write_text(json.dumps(template, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"Created config at: {target}")
    return 0


_FORBIDDEN_ROOT_PATHS = frozenset({"/", "/System", "/usr", "/etc", "/var", "/private", "/bin", "/sbin"})


def _write_config_atomic(target: Path, data: dict) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    os.replace(tmp, target)


def _cmd_add_root(config_path: Optional[str], raw_paths: list[str]) -> int:
    target = Path(config_path or DEFAULT_CONFIG_PATH).expanduser()
    home_real = os.path.realpath(os.path.expanduser("~"))

    resolved_inputs: list[str] = []
    for raw in raw_paths:
        p_str = str(raw or "").strip()
        if not p_str:
            print(json.dumps({"ok": False, "error": "Path cannot be empty."}, indent=2), file=sys.stderr)
            return 1
        resolved = os.path.realpath(os.path.expanduser(p_str))
        if not os.path.isdir(resolved):
            print(
                json.dumps({"ok": False, "error": f"Directory does not exist: {resolved}"}, indent=2),
                file=sys.stderr,
            )
            return 1
        if resolved in _FORBIDDEN_ROOT_PATHS or resolved == home_real:
            print(
                json.dumps(
                    {
                        "ok": False,
                        "error": f"Refusing to approve overly broad root '{resolved}'. Specify a concrete project folder.",
                    },
                    indent=2,
                ),
                file=sys.stderr,
            )
            return 1
        resolved_inputs.append(resolved)

    if target.is_file():
        try:
            data = json.loads(target.read_text(encoding="utf-8"))
            if not isinstance(data, dict):
                raise ValueError("config.json root must be a JSON object")
        except Exception as exc:
            print(json.dumps({"ok": False, "error": f"Failed to read {target}: {exc}"}, indent=2), file=sys.stderr)
            return 1
    else:
        data = {
            "allowed_roots": [],
            "developer_dir": "/Applications/Xcode.app/Contents/Developer",
            "extra_paths": [],
            "allow_dotenv_read": False,
            "allow_docker_exec": True,
            "allow_docker_compose_down_volumes": False,
            "max_timeout_sec": 900,
            "max_concurrent_services": 5,
            "agent_mode": "auto",
            "agent_port": 47821,
        }

    existing = [str(r) for r in (data.get("allowed_roots") or []) if str(r).strip()]
    existing_real = {os.path.realpath(os.path.expanduser(r)) for r in existing}
    added: list[str] = []
    already_present: list[str] = []
    for r in resolved_inputs:
        if r in existing_real:
            already_present.append(r)
        else:
            existing.append(r)
            existing_real.add(r)
            added.append(r)

    data["allowed_roots"] = existing
    _write_config_atomic(target, data)
    print(
        json.dumps(
            {
                "ok": True,
                "config_path": str(target),
                "added": added,
                "already_present": already_present,
                "allowed_roots": existing,
                "next_step": "Run reload_server (or restart LaunchAgent via ./scripts/install_mac.sh) so the running daemon picks up the new root.",
            },
            indent=2,
            ensure_ascii=False,
        )
    )
    return 0


def _cmd_remove_root(config_path: Optional[str], raw_paths: list[str]) -> int:
    target = Path(config_path or DEFAULT_CONFIG_PATH).expanduser()
    if not target.is_file():
        print(json.dumps({"ok": False, "error": f"Config not found: {target}"}, indent=2), file=sys.stderr)
        return 1
    try:
        data = json.loads(target.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError("config.json root must be a JSON object")
    except Exception as exc:
        print(json.dumps({"ok": False, "error": f"Failed to read {target}: {exc}"}, indent=2), file=sys.stderr)
        return 1

    existing = [str(r) for r in (data.get("allowed_roots") or []) if str(r).strip()]
    to_remove_raw = {str(p).strip() for p in raw_paths if str(p).strip()}
    to_remove_real = {os.path.realpath(os.path.expanduser(p)) for p in to_remove_raw}

    kept: list[str] = []
    removed: list[str] = []
    for entry in existing:
        entry_real = os.path.realpath(os.path.expanduser(entry))
        if entry in to_remove_raw or entry_real in to_remove_real:
            removed.append(entry)
        else:
            kept.append(entry)

    removed_real = {os.path.realpath(os.path.expanduser(r)) for r in removed}
    not_found = [p for p in raw_paths if os.path.realpath(os.path.expanduser(p)) not in removed_real]

    data["allowed_roots"] = kept
    _write_config_atomic(target, data)
    print(
        json.dumps(
            {
                "ok": True,
                "config_path": str(target),
                "removed": removed,
                "not_found": not_found,
                "allowed_roots": kept,
            },
            indent=2,
            ensure_ascii=False,
        )
    )
    return 0


def _cmd_list_roots(config_path: Optional[str]) -> int:
    cfg = load_config(config_path_override=config_path)
    print(
        json.dumps(
            {
                "ok": True,
                "config_path": str(cfg.config_path),
                "allowed_roots": cfg.allowed_roots,
            },
            indent=2,
            ensure_ascii=False,
        )
    )
    return 0


def run_smoke_test(cfg: ServerConfig, cwd_hint: Optional[str] = None) -> int:
    """Verify live LaunchAgent health and cross-process async job recovery."""
    health = check_agent_health(cfg, timeout_sec=2.0)
    if not (health.get("reachable") and health.get("ok")):
        print(
            json.dumps({"ok": False, "stage": "health", "error": "LaunchAgent not healthy", "health": health}, indent=2),
            file=sys.stderr,
        )
        return 1

    guard = RootGuard(cfg)
    candidates: list[str] = []
    if cwd_hint:
        candidates.append(cwd_hint)
    candidates.append(os.getcwd())
    candidates.extend(cfg.allowed_roots)

    target_cwd: Optional[str] = None
    for cand in candidates:
        expanded = os.path.expanduser(cand)
        if not os.path.isdir(expanded):
            continue
        try:
            target_cwd = guard.resolve_dir(expanded)
            break
        except (PermissionError, ValueError):
            continue

    if not target_cwd:
        print(
            json.dumps(
                {
                    "ok": False,
                    "stage": "resolve_cwd",
                    "error": "No existing directory found inside allowed_roots.",
                    "allowed_roots": cfg.allowed_roots,
                },
                indent=2,
            ),
            file=sys.stderr,
        )
        return 1

    started = call_agent_job_start(
        cfg,
        {
            "name": "install-smoke",
            "cmd": ["python3", "--version"],
            "cwd": target_cwd,
            "timeout_sec": 30,
            "initial_wait_sec": 0,
        },
        timeout_sec=15,
    )
    job_id = str(started.get("job_id") or "")
    if not job_id:
        print(
            json.dumps({"ok": False, "stage": "job_start", "error": "LaunchAgent /jobs/start failed", "response": started}, indent=2),
            file=sys.stderr,
        )
        return 1

    # Fresh JobManager with empty in-memory registry simulates MCP stdio restart/recycling.
    fresh_jm = JobManager(cfg)
    status = fresh_jm.status(job_id, wait_sec=5)
    ok = (
        status.get("status") == "done"
        and status.get("exit_code") == 0
        and status.get("execution_backend") == "launch_agent"
    )
    summary = {
        "ok": ok,
        "job_id": job_id,
        "cwd": target_cwd,
        "status": status.get("status"),
        "exit_code": status.get("exit_code"),
        "execution_backend": status.get("execution_backend"),
    }
    if not ok:
        summary["stage"] = "job_status"
        summary["detail"] = status
        print(json.dumps(summary, indent=2, ensure_ascii=False), file=sys.stderr)
        return 1

    print(json.dumps(summary, indent=2, ensure_ascii=False))
    return 0


def _read_tail_lines(path: Path, limit: int, *, max_bytes: int = 262144) -> list[str]:
    if not path.is_file() or limit <= 0 or max_bytes <= 0:
        return []
    try:
        size = path.stat().st_size
        truncated = size > max_bytes
        with path.open("rb") as fh:
            if truncated:
                fh.seek(-max_bytes, os.SEEK_END)
            raw = fh.read()
        lines = raw.decode("utf-8", errors="replace").splitlines()
        if truncated and lines:
            lines = lines[1:]
        return lines[-limit:]
    except OSError:
        return []


def _summarize_audit_log(audit_log_path: Path, *, limit: int = 200) -> dict[str, Any]:
    """Read tail of audit.jsonl in O(1) memory and summarize events, errors, and blocks."""
    capped = max(1, min(int(limit), 1000))
    if not audit_log_path.is_file():
        return {
            "audit_log_exists": False,
            "entries_scanned": 0,
            "error_count": 0,
            "blocked_count": 0,
            "top_events": [],
            "recent_errors": [],
        }

    raw_lines = _read_tail_lines(audit_log_path, capped, max_bytes=262144)
    event_counts: dict[str, int] = {}
    error_count = 0
    blocked_count = 0
    recent_errors: list[dict[str, Any]] = []
    scanned = 0

    for line in raw_lines:
        try:
            entry = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(entry, dict):
            continue
        scanned += 1
        raw_ev = str(entry.get("event") or entry.get("tool") or entry.get("cmd") or "unknown")
        ev = redact_secrets(raw_ev)[:80]
        event_counts[ev] = event_counts.get(ev, 0) + 1

        is_blocked = bool(
            entry.get("blocked")
            or entry.get("lifecycle_gate_blocked")
            or ev.lower().endswith("_blocked")
        )
        exit_code = entry.get("exit_code")
        is_error = (
            entry.get("ok") is False
            or bool(entry.get("error"))
            or (isinstance(exit_code, int) and not isinstance(exit_code, bool) and exit_code != 0)
        )
        if is_blocked:
            blocked_count += 1
        if is_error:
            error_count += 1
        if is_error or is_blocked:
            err_msg = redact_secrets(str(entry.get("error") or entry.get("reason") or ""))[:200]
            recent_errors.append(
                {
                    "ts": entry.get("ts") or entry.get("timestamp"),
                    "event": ev,
                    "exit_code": exit_code,
                    "blocked": is_blocked,
                    "error": err_msg or None,
                }
            )

    top_events = [
        {"event": name, "count": cnt}
        for name, cnt in sorted(event_counts.items(), key=lambda kv: (-kv[1], kv[0]))[:12]
    ]
    return {
        "audit_log_exists": True,
        "entries_scanned": scanned,
        "error_count": error_count,
        "blocked_count": blocked_count,
        "top_events": top_events,
        "recent_errors": recent_errors[-10:],
    }


def build_diagnostics_report(
    cfg: ServerConfig,
    *,
    tail_lines: int = 25,
    audit_limit: int = 0,
    include_telemetry: bool = False,
) -> tuple[dict[str, Any], int]:
    """Build structured diagnostics report for CLI --diagnose and MCP server_diagnostics."""
    state_dir = cfg.audit_log_path.parent
    server_log = state_dir / "server.log"
    crash_log = state_dir / "crash.log"

    agent_health = check_agent_health(cfg, timeout_sec=1.5)
    agent_ok = bool(agent_health.get("reachable") and agent_health.get("ok"))
    agent_version = str(agent_health.get("version") or "")
    version_mismatch = bool(agent_ok and agent_version and agent_version != __version__)
    agent_roots = agent_health.get("allowed_roots")
    missing_agent_roots = (
        sorted(set(cfg.allowed_roots) - set(agent_roots))
        if (agent_ok and isinstance(agent_roots, list))
        else []
    )
    roots_mismatch = bool(agent_ok and isinstance(agent_roots, list) and set(cfg.allowed_roots) != set(agent_roots))

    capped_tail = max(1, min(int(tail_lines), 100))
    server_all = _read_tail_lines(server_log, 400)
    crash_tail = [redact_secrets(ln) for ln in _read_tail_lines(crash_log, capped_tail)]
    server_tail = [redact_secrets(ln) for ln in (server_all[-capped_tail:] if server_all else [])]

    counts = {
        "starts": sum(1 for ln in server_all if " started |" in ln),
        "clean_eofs": sum(1 for ln in server_all if "stdin reached EOF" in ln),
        "signals": sum(1 for ln in server_all if "Received signal " in ln),
        "broken_pipes": sum(1 for ln in server_all if "stdout write failed" in ln),
        "fatal_errors": sum(
            1 for ln in server_all if ("Fatal error in serve_forever" in ln or "Unhandled error in handle_message" in ln)
        ),
        "tool_exceptions": sum(1 for ln in server_all if " raised " in ln and "Tool '" in ln),
        "crash_log_lines": len(crash_tail),
    }

    has_crash = any(ln.strip() for ln in crash_tail)
    exit_code = 0
    if has_crash:
        likely_source = "server_crash"
        verdict = "Fatal native crash recorded in crash.log (faulthandler)."
        recommendation = "Inspect crash_log_tail and report the stack trace; re-run ./scripts/install_mac.sh."
        exit_code = 1
    elif counts["fatal_errors"] > 0:
        likely_source = "server_exception"
        verdict = "Unhandled exception recorded in server.log."
        recommendation = "Inspect server_log_tail for the traceback and fix the handler."
        exit_code = 1
    elif cfg.agent_mode != "off" and not agent_ok:
        likely_source = "launch_agent_down"
        verdict = "LaunchAgent daemon is unreachable."
        recommendation = f"Run ./scripts/install_mac.sh to restart {PLIST_LABEL}."
        exit_code = 1
    elif version_mismatch:
        likely_source = "stale_daemon"
        verdict = f"LaunchAgent is running v{agent_version} while CLI is v{__version__}."
        recommendation = "Run ./scripts/install_mac.sh and open a new MCP chat so both daemon and stdio run the latest version."
    elif counts["clean_eofs"] > 0 or counts["signals"] > 0 or counts["broken_pipes"] > 0:
        likely_source = "client_or_bridge_disconnect"
        verdict = (
            "CodeLeash exited cleanly on client EOF/signal/broken pipe with zero server crashes — "
            "disconnect likely originated in the MCP client app, sleep/App Nap, or network bridge."
        )
        recommendation = "Mention @CodeLeash again or start a fresh chat; use job_start/job_status for >15s commands."
    elif counts["starts"] > 0:
        likely_source = "healthy_active"
        verdict = "Server started cleanly with no recorded disconnects or crashes."
        recommendation = "No action needed."
    else:
        likely_source = "no_logs_yet"
        verdict = "No server.log or crash.log entries found yet."
        recommendation = "Ensure you ran ./scripts/install_mac.sh and opened a new MCP chat on v4.2.1+."

    report: dict[str, Any] = {
        "ok": exit_code == 0,
        "cli_version": __version__,
        "likely_source": likely_source,
        "verdict": verdict,
        "recommendation": recommendation,
        "agent": {
            "mode": cfg.agent_mode,
            "reachable": agent_ok,
            "version": agent_version or None,
            "version_mismatch": version_mismatch,
            "roots_mismatch": roots_mismatch,
            "missing_roots": missing_agent_roots,
            "url": cfg.agent_url,
        },
        "counts": counts,
        "logs": {
            "server_log_path": str(server_log),
            "server_log_exists": server_log.is_file(),
            "crash_log_path": str(crash_log),
            "crash_log_exists": crash_log.is_file(),
            "server_log_tail": server_tail,
            "crash_log_tail": crash_tail,
        },
    }

    if audit_limit > 0:
        report["audit_summary"] = _summarize_audit_log(cfg.audit_log_path, limit=audit_limit)

    if include_telemetry:
        try:
            from .telemetry import compute_gate_telemetry_summary

            report["telemetry_summary"] = compute_gate_telemetry_summary(state_dir, cfg)
        except Exception as exc:
            report["telemetry_summary"] = {"ok": False, "error": str(exc)}

    return report, exit_code


def run_diagnose(cfg: ServerConfig, tail_lines: int = 25) -> int:
    """Diagnose recent MCP disconnects by inspecting LaunchAgent health, server.log, and crash.log."""
    report, exit_code = build_diagnostics_report(
        cfg,
        tail_lines=tail_lines,
        audit_limit=0,
        include_telemetry=False,
    )
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return exit_code


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="codeleash",
        description="CodeLeash — Zero-dependency local MCP execution harness & CI compliance gate for macOS, Linux, and WSL2.",
    )
    parser.add_argument("--config", help="Path to config.json")
    parser.add_argument(
        "--profile",
        choices=["full", "minimal", "web", "apple", "backend", "auto"],
        help="Active stack/capability envelope (default: full)",
    )
    parser.add_argument(
        "--toolsets",
        help="Comma-separated extra toolsets to enable on top of --profile (e.g. docker,github)",
    )
    parser.add_argument(
        "--phase",
        choices=["all", "plan", "execute", "review"],
        help="Active workflow phase mask (default: all)",
    )
    parser.add_argument(
        "--lock-phase",
        action="store_true",
        help="Hard-lock the session to --phase (blocks set_phase and workflow auto-transitions)",
    )
    parser.add_argument("--root", action="append", dest="roots", help="Approved root folder for this session (repeatable)")
    parser.add_argument("--add-root", action="append", dest="add_roots", help="Persistently add an approved folder to config.json (repeatable)")
    parser.add_argument("--remove-root", action="append", dest="remove_roots", help="Persistently remove an approved folder from config.json (repeatable)")
    parser.add_argument("--list-roots", action="store_true", help="List approved folders from config.json and exit")
    parser.add_argument("--agent", action="store_true", help="Run the unsandboxed LaunchAgent HTTP daemon")
    parser.add_argument("--agent-status", action="store_true", help="Check LaunchAgent health and exit")
    parser.add_argument("--init-token", action="store_true", help="Ensure agent.token exists (0600) and exit")
    parser.add_argument("--check", action="store_true", help="Print environment/config/agent diagnostics and exit")
    parser.add_argument("--diagnose", action="store_true", help="Diagnose recent disconnects using server.log, crash.log, and LaunchAgent health")
    parser.add_argument("--tail", type=int, default=25, help="Tail line count for --diagnose (default: 25)")
    parser.add_argument("--smoke-test", action="store_true", help="Run live LaunchAgent cross-process async job smoke test and exit")
    parser.add_argument("--cwd", help="Preferred working directory for --smoke-test")
    parser.add_argument("--init-config", action="store_true", help="Generate default config.json and exit")
    parser.add_argument("--list-tools", action="store_true", help="List all registered MCP tools and exit")
    parser.add_argument("--feedback-report", action="store_true", help="Print prioritized open AI tool feedback report and exit")
    parser.add_argument("--watch", action="store_true", help="Auto hot-reload when codeleash .py files or config.json change")
    parser.add_argument("--dashboard", action="store_true", help="Start the local Mission Control web dashboard in the background on 127.0.0.1")
    parser.add_argument("--foreground", action="store_true", help="Keep --dashboard attached to the current terminal instead of detaching")
    parser.add_argument("--dashboard-status", action="store_true", help="Check whether the background Mission Control dashboard is running and exit")
    parser.add_argument("--dashboard-stop", action="store_true", help="Stop the background Mission Control dashboard daemon and exit")
    parser.add_argument("--dashboard-port", type=int, default=47822, help="Port for --dashboard (default: 47822)")
    parser.add_argument("--no-open", action="store_true", help="Do not auto-open the browser when starting --dashboard")
    parser.add_argument(
        "--setup",
        choices=["claude-code", "cursor", "codex", "gemini", "vscode", "all"],
        help="Print ready-to-paste MCP client configuration (defaults to --profile auto) and exit",
    )
    parser.add_argument(
        "--ci-check",
        metavar="PROJECT_DIR",
        help="Run headless compliance + policy freshness gate for CI/Linux/macOS and exit (0=pass, 1=fail)",
    )
    parser.add_argument(
        "--fail-on-stale-policy",
        action="store_true",
        help="Fail --ci-check if policy freshness audit reports stale paths or bloated docs",
    )
    parser.add_argument(
        "--token-report",
        action="store_true",
        help="Print deterministic Token Savings & ROI report from audit.jsonl (and optional Claude Code logs) and exit",
    )
    parser.add_argument(
        "--days",
        type=int,
        default=14,
        help="Rolling window in days for --token-report (default: 14)",
    )
    parser.add_argument(
        "--with-claude-logs",
        action="store_true",
        help="Include real Claude Code ~/.claude/projects JSONL comparison in --token-report",
    )
    parser.add_argument(
        "--token-compare",
        nargs=2,
        metavar=("ARM_A_JSON", "ARM_B_JSON"),
        help="Compare two A/B benchmark JSON result files (e.g. Raw Antigravity/Claude vs CodeLeash) and exit",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="output_json",
        help="Emit machine-readable JSON output for --setup, --ci-check, --token-report, or --token-compare",
    )
    parser.add_argument("--version", action="store_true", help="Print version and exit")
    args = parser.parse_args(argv)

    if args.version:
        print(f"{SERVER_NAME} {__version__}")
        return 0
    if args.setup:
        from .onboarding import generate_client_setup, render_setup_text

        try:
            payload = generate_client_setup(
                args.setup,
                profile=args.profile or "auto",
                roots=args.roots,
            )
        except ValueError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2
        if args.output_json:
            print(json.dumps(payload, indent=2, ensure_ascii=False))
        else:
            print(render_setup_text(payload))
        return 0
    if args.ci_check is not None:
        from .onboarding import render_ci_check_text, run_ci_check

        report, exit_code = run_ci_check(
            args.ci_check,
            fail_on_stale_policy=args.fail_on_stale_policy,
        )
        if args.output_json:
            print(json.dumps(report, indent=2, ensure_ascii=False))
        else:
            print(render_ci_check_text(report))
        return exit_code
    if args.init_config:
        return _cmd_init_config(args.config, args.roots)
    if args.add_roots:
        return _cmd_add_root(args.config, args.add_roots)
    if args.remove_roots:
        return _cmd_remove_root(args.config, args.remove_roots)
    if args.list_roots:
        return _cmd_list_roots(args.config)

    cli_toolsets = (
        [t.strip() for t in args.toolsets.split(",") if t.strip()]
        if args.toolsets
        else None
    )
    cfg = load_config(
        config_path_override=args.config,
        cli_roots=args.roots,
        cli_profile=args.profile,
        cli_toolsets=cli_toolsets,
        cli_phase=args.phase,
        cli_lock_phase=True if args.lock_phase else None,
    )
    if args.token_compare:
        from .token_meter import compare_ab_runs

        p_a, p_b = Path(args.token_compare[0]), Path(args.token_compare[1])
        try:
            raw_a = json.loads(p_a.read_text(encoding="utf-8"))
            raw_b = json.loads(p_b.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            print(f"Error reading A/B files: {exc}", file=sys.stderr)
            return 2
        runs_a = raw_a.get("runs", raw_a) if isinstance(raw_a, dict) else raw_a
        runs_b = raw_b.get("runs", raw_b) if isinstance(raw_b, dict) else raw_b
        cmp_res = compare_ab_runs(
            runs_a if isinstance(runs_a, list) else [],
            runs_b if isinstance(runs_b, list) else [],
            arm_a_label=str(raw_a.get("label", p_a.stem)) if isinstance(raw_a, dict) else p_a.stem,
            arm_b_label=str(raw_b.get("label", p_b.stem)) if isinstance(raw_b, dict) else p_b.stem,
        )
        print(json.dumps(cmp_res, indent=2, ensure_ascii=False))
        return 0
    if args.feedback_report:
        from .feedback import FeedbackStore

        report = FeedbackStore(state_dir=cfg.audit_log_path.parent).review(status="open", limit=50)
        print(json.dumps(report, indent=2, ensure_ascii=False))
        return 0
    if args.token_report:
        from .token_meter import compute_token_savings_report, render_token_report_markdown

        tok_report = compute_token_savings_report(
            cfg.audit_log_path,
            window_days=max(1, min(int(args.days), 90)),
            include_claude_logs=bool(args.with_claude_logs),
        )
        if args.output_json:
            print(json.dumps(tok_report, indent=2, ensure_ascii=False))
        else:
            print(render_token_report_markdown(tok_report))
        return 0
    if args.init_token:
        get_or_create_agent_token(cfg.agent_token_path)
        print(f"Token ready at: {cfg.agent_token_path}")
        return 0
    if args.agent_status:
        info = check_agent_health(cfg, timeout_sec=1.5)
        print(json.dumps(info, indent=2, ensure_ascii=False))
        return 0 if info.get("reachable") else 1
    if args.agent:
        return serve_agent(cfg)
    if args.check:
        return _cmd_check(args.config, args.roots)
    if args.diagnose:
        return run_diagnose(cfg, tail_lines=args.tail)
    if args.smoke_test:
        return run_smoke_test(cfg, cwd_hint=args.cwd)
    if args.dashboard_status:
        from .dashboard import dashboard_status

        st = dashboard_status(cfg, port=args.dashboard_port)
        print(json.dumps(st, indent=2, ensure_ascii=False))
        return 0 if st.get("running") else 1
    if args.dashboard_stop:
        from .dashboard import stop_dashboard_daemon

        res = stop_dashboard_daemon(cfg, port=args.dashboard_port)
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0 if res.get("ok") else 1
    if args.dashboard:
        from .dashboard import serve_dashboard, start_dashboard_daemon

        if args.foreground:
            return serve_dashboard(cfg, port=args.dashboard_port, open_browser=not args.no_open)
        res = start_dashboard_daemon(
            cfg,
            port=args.dashboard_port,
            open_browser=not args.no_open,
            config_path=args.config,
        )
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0 if res.get("ok") else 1

    registry = build_registry()
    if args.list_tools:
        from .profiles import resolve_active_tools

        active_names = resolve_active_tools(
            registry.tool_names(),
            profile=cfg.tool_profile,
            phase=cfg.workflow_phase,
            enabled_toolsets=cfg.enabled_toolsets,
            allowed_roots=cfg.allowed_roots,
            tool_categories=registry.tool_categories(),
        )
        for tool in registry.list_tools(allowed_names=active_names):
            print(f"{tool['name']}: {tool['description']}")
        return 0

    if args.watch:
        cfg.hot_reload = True
    server = MCPServer(cfg, registry)
    server.serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
