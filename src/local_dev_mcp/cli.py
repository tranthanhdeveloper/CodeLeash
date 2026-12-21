"""CLI entrypoint for CodeLeash MCP server, LaunchAgent daemon, and diagnostics."""

from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
from pathlib import Path
from typing import Optional, Sequence

from . import SERVER_NAME, __version__
from .agent import call_agent_job_start, check_agent_health, serve_agent
from .config import (
    DEFAULT_CONFIG_PATH,
    RootGuard,
    ServerConfig,
    build_macos_path,
    get_or_create_agent_token,
    load_config,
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
    template = {
        "allowed_roots": roots or [str(Path.home() / "devs")],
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
    target.write_text(json.dumps(template, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"Created config at: {target}")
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


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="local-dev-mcp",
        description="CodeLeash MCP Server & LaunchAgent for code compliance, Xcode, Docker, and Node.js on macOS.",
    )
    parser.add_argument("--config", help="Path to config.json")
    parser.add_argument("--root", action="append", dest="roots", help="Approved root folder (repeatable)")
    parser.add_argument("--agent", action="store_true", help="Run the unsandboxed LaunchAgent HTTP daemon")
    parser.add_argument("--agent-status", action="store_true", help="Check LaunchAgent health and exit")
    parser.add_argument("--init-token", action="store_true", help="Ensure agent.token exists (0600) and exit")
    parser.add_argument("--check", action="store_true", help="Print environment/config/agent diagnostics and exit")
    parser.add_argument("--smoke-test", action="store_true", help="Run live LaunchAgent cross-process async job smoke test and exit")
    parser.add_argument("--cwd", help="Preferred working directory for --smoke-test")
    parser.add_argument("--init-config", action="store_true", help="Generate default config.json and exit")
    parser.add_argument("--list-tools", action="store_true", help="List all registered MCP tools and exit")
    parser.add_argument("--feedback-report", action="store_true", help="Print prioritized open AI tool feedback report and exit")
    parser.add_argument("--watch", action="store_true", help="Auto hot-reload when local_dev_mcp .py files or config.json change")
    parser.add_argument("--version", action="store_true", help="Print version and exit")
    args = parser.parse_args(argv)

    if args.version:
        print(f"{SERVER_NAME} {__version__}")
        return 0
    if args.init_config:
        return _cmd_init_config(args.config, args.roots)

    cfg = load_config(config_path_override=args.config, cli_roots=args.roots)
    if args.feedback_report:
        from .feedback import FeedbackStore

        report = FeedbackStore(state_dir=cfg.audit_log_path.parent).review(status="open", limit=50)
        print(json.dumps(report, indent=2, ensure_ascii=False))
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
    if args.smoke_test:
        return run_smoke_test(cfg, cwd_hint=args.cwd)

    registry = build_registry()
    if args.list_tools:
        for tool in registry.list_tools():
            print(f"{tool['name']}: {tool['description']}")
        return 0

    if args.watch:
        cfg.hot_reload = True
    server = MCPServer(cfg, registry)
    server.serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
