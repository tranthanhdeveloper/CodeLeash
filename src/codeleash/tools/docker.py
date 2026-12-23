"""Docker & Docker Compose control, inspection, log reading, and build tools."""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any

from ..config import assert_safe_value
from ..registry import Registry, ToolContext

COMPOSE_FILENAMES = ("compose.yaml", "compose.yml", "docker-compose.yaml", "docker-compose.yml")
SAFE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
SAFE_TAG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}$")


def parse_json_lines(raw: str) -> list[dict[str, Any]]:
    """Parse newline-delimited JSON objects (used by `docker ps --format json` / `compose ps`)."""
    out: list[dict[str, Any]] = []
    text = (raw or "").strip()
    if not text:
        return out
    if text.startswith("["):
        try:
            arr = json.loads(text)
            return arr if isinstance(arr, list) else []
        except json.JSONDecodeError:
            pass
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
            if isinstance(obj, dict):
                out.append(obj)
        except json.JSONDecodeError:
            continue
    return out


def _validate_identifier(val: str, label: str) -> str:
    if not val or not isinstance(val, str) or not SAFE_NAME_RE.match(val):
        raise ValueError(f"Invalid {label}: {val!r}")
    return val


def _require_compose_dir(ctx: ToolContext, project_dir: str, compose_file: str | None = None) -> list[str]:
    if compose_file:
        resolved = ctx.guard.resolve_file(compose_file, base_dir=project_dir, check_blocked=False)
        return ["-f", resolved]
    root = Path(project_dir)
    for candidate in COMPOSE_FILENAMES:
        if (root / candidate).is_file():
            return []
    raise ValueError(
        f"No Docker Compose file ({', '.join(COMPOSE_FILENAMES)}) found in {project_dir}."
    )


def _handle_docker_status(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    cwd = os.path.expanduser("~")
    info_res = ctx.runner.run(["docker", "info", "--format", "{{json .}}"], cwd=cwd, timeout_sec=15, req_id=ctx.req_id)
    compose_res = ctx.runner.run(["docker", "compose", "version", "--short"], cwd=cwd, timeout_sec=15, req_id=ctx.req_id)
    if not info_res.get("ok"):
        return {
            "ok": False,
            "daemon_running": False,
            "error": info_res.get("stderr") or info_res.get("error") or "Docker daemon unavailable",
            "compose_version": (compose_res.get("stdout") or "").strip() or None,
        }
    summary: dict[str, Any] = {}
    try:
        data = json.loads(info_res.get("stdout", "{}"))
        summary = {
            "server_version": data.get("ServerVersion"),
            "containers": data.get("Containers"),
            "containers_running": data.get("ContainersRunning"),
            "containers_paused": data.get("ContainersPaused"),
            "containers_stopped": data.get("ContainersStopped"),
            "images": data.get("Images"),
            "operating_system": data.get("OperatingSystem"),
            "architecture": data.get("Architecture"),
            "cpus": data.get("NCPU"),
        }
    except json.JSONDecodeError:
        pass
    return {
        "ok": True,
        "daemon_running": True,
        "compose_version": (compose_res.get("stdout") or "").strip() or None,
        "info": summary,
    }


def _handle_docker_ps(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    cmd = ["docker", "ps", "--format", "{{json .}}"]
    if args.get("all"):
        cmd.append("-a")
    if args.get("filter_name"):
        fname = assert_safe_value(str(args["filter_name"]), "filter_name")
        cmd.extend(["--filter", f"name={fname}"])
    res = ctx.runner.run(cmd, cwd=os.path.expanduser("~"), timeout_sec=20, req_id=ctx.req_id)
    if not res.get("ok"):
        return res
    containers = parse_json_lines(res.get("stdout", ""))
    compact = [
        {
            "id": c.get("ID"),
            "name": c.get("Names"),
            "image": c.get("Image"),
            "state": c.get("State"),
            "status": c.get("Status"),
            "ports": c.get("Ports"),
            "networks": c.get("Networks"),
        }
        for c in containers
    ]
    return {"ok": True, "count": len(compact), "containers": compact}


def _handle_docker_logs(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    container = _validate_identifier(args.get("container", ""), "container")
    tail = max(1, min(int(args.get("tail", 150)), 2000))
    cmd = ["docker", "logs", "--tail", str(tail)]
    if args.get("since"):
        cmd.extend(["--since", assert_safe_value(str(args["since"]), "since")])
    if args.get("timestamps"):
        cmd.append("--timestamps")
    cmd.append(container)
    return ctx.runner.run(cmd, cwd=os.path.expanduser("~"), timeout_sec=30, req_id=ctx.req_id)


def _handle_docker_inspect(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    container = _validate_identifier(args.get("container", ""), "container")
    res = ctx.runner.run(
        ["docker", "inspect", container],
        cwd=os.path.expanduser("~"),
        timeout_sec=20,
        req_id=ctx.req_id,
    )
    if not res.get("ok"):
        return res
    try:
        arr = json.loads(res.get("stdout", "[]"))
        c = arr[0] if arr else {}
    except Exception as exc:
        return {"ok": False, "error": f"Failed to parse docker inspect output: {exc}"}

    state = c.get("State") or {}
    config = c.get("Config") or {}
    net = c.get("NetworkSettings") or {}
    env_keys = sorted(
        entry.split("=", 1)[0]
        for entry in (config.get("Env") or [])
        if isinstance(entry, str) and "=" in entry
    )
    mounts = [
        {"type": m.get("Type"), "source": m.get("Source"), "destination": m.get("Destination"), "rw": m.get("RW")}
        for m in (c.get("Mounts") or [])
    ]
    return {
        "ok": True,
        "id": (c.get("Id") or "")[:12],
        "name": (c.get("Name") or "").lstrip("/"),
        "image": config.get("Image"),
        "created": c.get("Created"),
        "state": {
            "status": state.get("Status"),
            "running": state.get("Running"),
            "exit_code": state.get("ExitCode"),
            "oom_killed": state.get("OOMKilled"),
            "restart_count": c.get("RestartCount"),
            "health": (state.get("Health") or {}).get("Status"),
        },
        "ports": net.get("Ports"),
        "networks": list((net.get("Networks") or {}).keys()),
        "mounts": mounts,
        "env_keys": env_keys,
        "cmd": config.get("Cmd"),
        "entrypoint": config.get("Entrypoint"),
    }


def _handle_compose_ps(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    project_dir = ctx.guard.resolve_dir(args.get("project_dir", ""))
    file_args = _require_compose_dir(ctx, project_dir, args.get("compose_file"))
    cmd = ["docker", "compose", *file_args, "ps", "--format", "json"]
    if args.get("all"):
        cmd.append("-a")
    res = ctx.runner.run(cmd, cwd=project_dir, timeout_sec=30, req_id=ctx.req_id)
    if not res.get("ok"):
        return res
    services = parse_json_lines(res.get("stdout", ""))
    return {"ok": True, "project_dir": project_dir, "count": len(services), "services": services}


def _handle_compose_up(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    project_dir = ctx.guard.resolve_dir(args.get("project_dir", ""))
    file_args = _require_compose_dir(ctx, project_dir, args.get("compose_file"))
    cmd = ["docker", "compose", *file_args, "up", "-d"]
    if args.get("build"):
        cmd.append("--build")
    if args.get("wait"):
        cmd.append("--wait")
    if args.get("remove_orphans", True):
        cmd.append("--remove-orphans")
    for svc in args.get("services") or []:
        cmd.append(_validate_identifier(svc, "service"))
    return ctx.runner.run(
        cmd,
        cwd=project_dir,
        timeout_sec=int(args.get("timeout_sec", 300)),
        req_id=ctx.req_id,
        on_progress=ctx.on_progress,
        progress_label="Starting Docker Compose stack",
        serialize_dir=True,
    )


def _handle_compose_down(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    project_dir = ctx.guard.resolve_dir(args.get("project_dir", ""))
    file_args = _require_compose_dir(ctx, project_dir, args.get("compose_file"))
    volumes = bool(args.get("volumes", False))
    if volumes and not ctx.config.allow_docker_compose_down_volumes:
        raise PermissionError(
            "Removing Docker volumes (`volumes=true`) is disabled by default. "
            "Set `allow_docker_compose_down_volumes: true` in config.json to enable."
        )
    cmd = ["docker", "compose", *file_args, "down"]
    if args.get("remove_orphans", True):
        cmd.append("--remove-orphans")
    if volumes:
        cmd.append("--volumes")
    return ctx.runner.run(
        cmd,
        cwd=project_dir,
        timeout_sec=int(args.get("timeout_sec", 120)),
        req_id=ctx.req_id,
        on_progress=ctx.on_progress,
        progress_label="Stopping Docker Compose stack",
        serialize_dir=True,
    )


def _handle_compose_restart(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    project_dir = ctx.guard.resolve_dir(args.get("project_dir", ""))
    file_args = _require_compose_dir(ctx, project_dir, args.get("compose_file"))
    cmd = ["docker", "compose", *file_args, "restart"]
    for svc in args.get("services") or []:
        cmd.append(_validate_identifier(svc, "service"))
    return ctx.runner.run(
        cmd,
        cwd=project_dir,
        timeout_sec=int(args.get("timeout_sec", 120)),
        req_id=ctx.req_id,
        on_progress=ctx.on_progress,
        progress_label="Restarting Docker Compose services",
        serialize_dir=True,
    )


def _handle_compose_logs(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    project_dir = ctx.guard.resolve_dir(args.get("project_dir", ""))
    file_args = _require_compose_dir(ctx, project_dir, args.get("compose_file"))
    tail = max(1, min(int(args.get("tail", 150)), 2000))
    cmd = ["docker", "compose", *file_args, "logs", "--no-color", "--tail", str(tail)]
    if args.get("since"):
        cmd.extend(["--since", assert_safe_value(str(args["since"]), "since")])
    for svc in args.get("services") or []:
        cmd.append(_validate_identifier(svc, "service"))
    return ctx.runner.run(cmd, cwd=project_dir, timeout_sec=30, req_id=ctx.req_id)


def _handle_docker_exec(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    if not ctx.config.allow_docker_exec:
        raise PermissionError("docker_exec is disabled in config.json.")
    command = args.get("command")
    if not isinstance(command, list) or not command or not all(isinstance(c, str) and "\x00" not in c for c in command):
        raise ValueError("'command' must be a non-empty array of strings, e.g. ['npm', 'test'].")

    workdir = assert_safe_value(str(args["workdir"]), "workdir") if args.get("workdir") else None

    if args.get("project_dir") and args.get("service"):
        project_dir = ctx.guard.resolve_dir(args["project_dir"])
        file_args = _require_compose_dir(ctx, project_dir, args.get("compose_file"))
        service = _validate_identifier(args["service"], "service")
        cmd = ["docker", "compose", *file_args, "exec", "-T"]
        if workdir:
            cmd.extend(["-w", workdir])
        cmd.append(service)
        cmd.extend(command)
        cwd = project_dir
    elif args.get("container"):
        container = _validate_identifier(args["container"], "container")
        cmd = ["docker", "exec"]
        if workdir:
            cmd.extend(["-w", workdir])
        cmd.append(container)
        cmd.extend(command)
        cwd = os.path.expanduser("~")
    else:
        raise ValueError("Provide either 'container' or both 'project_dir' and 'service'.")

    return ctx.runner.run(
        cmd,
        cwd=cwd,
        timeout_sec=int(args.get("timeout_sec", 120)),
        req_id=ctx.req_id,
        on_progress=ctx.on_progress,
        progress_label="Running command inside container",
    )


def _handle_docker_build(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    project_dir = ctx.guard.resolve_dir(args.get("project_dir", ""))
    tag = args.get("tag")
    dockerfile = args.get("dockerfile", "Dockerfile")
    df_path = ctx.guard.resolve_file(dockerfile, base_dir=project_dir, check_blocked=False)
    cmd = ["docker", "build", "-f", df_path]
    if tag:
        tag_str = str(tag)
        if not SAFE_TAG_RE.match(tag_str):
            raise ValueError(f"Invalid Docker image tag: {tag_str!r}")
        cmd.extend(["-t", tag_str])
    if args.get("target"):
        cmd.extend(["--target", _validate_identifier(args["target"], "target")])
    if args.get("no_cache"):
        cmd.append("--no-cache")
    cmd.append(".")
    return ctx.runner.run(
        cmd,
        cwd=project_dir,
        timeout_sec=int(args.get("timeout_sec", 420)),
        req_id=ctx.req_id,
        on_progress=ctx.on_progress,
        progress_label=f"Building Docker image {tag or ''}".strip(),
        serialize_dir=True,
    )


def register(registry: Registry) -> None:
    registry.register_tool(
        name="docker_status",
        description="Check whether the local Docker daemon is running and get version/container counts.",
        input_schema={"type": "object", "properties": {}},
        annotations={"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
        handler=_handle_docker_status,
    )
    registry.register_tool(
        name="docker_ps",
        description="List Docker containers with structured status, state, image, and port mappings.",
        input_schema={
            "type": "object",
            "properties": {
                "all": {"type": "boolean", "default": False},
                "filter_name": {"type": "string"},
            },
        },
        annotations={"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
        handler=_handle_docker_ps,
    )
    registry.register_tool(
        name="docker_logs",
        description="Read recent logs from a Docker container (secrets redacted).",
        input_schema={
            "type": "object",
            "properties": {
                "container": {"type": "string"},
                "tail": {"type": "integer", "default": 150},
                "since": {"type": "string", "description": "e.g. '10m', '1h', or RFC3339 timestamp"},
                "timestamps": {"type": "boolean", "default": False},
            },
            "required": ["container"],
        },
        annotations={"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
        handler=_handle_docker_logs,
    )
    registry.register_tool(
        name="docker_inspect",
        description="Inspect a container's health, state, exit code, ports, mounts, networks, and env variable names (values redacted).",
        input_schema={
            "type": "object",
            "properties": {"container": {"type": "string"}},
            "required": ["container"],
        },
        annotations={"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
        handler=_handle_docker_inspect,
    )
    registry.register_tool(
        name="docker_compose_ps",
        description="List Docker Compose services and their statuses for an approved project directory.",
        input_schema={
            "type": "object",
            "properties": {
                "project_dir": {"type": "string"},
                "compose_file": {"type": "string"},
                "all": {"type": "boolean", "default": True},
            },
            "required": ["project_dir"],
        },
        annotations={"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
        handler=_handle_compose_ps,
    )
    registry.register_tool(
        name="docker_compose_up",
        description="Start Docker Compose services in detached mode (`docker compose up -d`) inside an approved project.",
        input_schema={
            "type": "object",
            "properties": {
                "project_dir": {"type": "string"},
                "compose_file": {"type": "string"},
                "services": {"type": "array", "items": {"type": "string"}},
                "build": {"type": "boolean", "default": False},
                "wait": {"type": "boolean", "default": False},
                "remove_orphans": {"type": "boolean", "default": True},
                "timeout_sec": {"type": "integer", "default": 300},
            },
            "required": ["project_dir"],
        },
        annotations={"readOnlyHint": False, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
        handler=_handle_compose_up,
    )
    registry.register_tool(
        name="docker_compose_down",
        description="Stop and remove Docker Compose containers for an approved project (volume removal blocked by default).",
        input_schema={
            "type": "object",
            "properties": {
                "project_dir": {"type": "string"},
                "compose_file": {"type": "string"},
                "remove_orphans": {"type": "boolean", "default": True},
                "volumes": {"type": "boolean", "default": False},
                "timeout_sec": {"type": "integer", "default": 120},
            },
            "required": ["project_dir"],
        },
        annotations={"readOnlyHint": False, "destructiveHint": True, "idempotentHint": True, "openWorldHint": False},
        handler=_handle_compose_down,
    )
    registry.register_tool(
        name="docker_compose_restart",
        description="Restart all or selected Docker Compose services in an approved project.",
        input_schema={
            "type": "object",
            "properties": {
                "project_dir": {"type": "string"},
                "compose_file": {"type": "string"},
                "services": {"type": "array", "items": {"type": "string"}},
                "timeout_sec": {"type": "integer", "default": 120},
            },
            "required": ["project_dir"],
        },
        annotations={"readOnlyHint": False, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
        handler=_handle_compose_restart,
    )
    registry.register_tool(
        name="docker_compose_logs",
        description="Read recent Docker Compose logs for all or selected services in an approved project.",
        input_schema={
            "type": "object",
            "properties": {
                "project_dir": {"type": "string"},
                "compose_file": {"type": "string"},
                "services": {"type": "array", "items": {"type": "string"}},
                "tail": {"type": "integer", "default": 150},
                "since": {"type": "string"},
            },
            "required": ["project_dir"],
        },
        annotations={"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
        handler=_handle_compose_logs,
    )
    registry.register_tool(
        name="docker_exec",
        description="Execute a command array inside a running Docker container or Compose service (no shell injection).",
        input_schema={
            "type": "object",
            "properties": {
                "container": {"type": "string", "description": "Container name or ID (if not using compose service)."},
                "project_dir": {"type": "string", "description": "Approved project dir (when targeting a compose service)."},
                "compose_file": {"type": "string"},
                "service": {"type": "string", "description": "Docker Compose service name."},
                "workdir": {"type": "string"},
                "command": {"type": "array", "items": {"type": "string"}, "description": "Argv array, e.g. ['npm', 'test']."},
                "timeout_sec": {"type": "integer", "default": 120},
            },
            "required": ["command"],
        },
        annotations={"readOnlyHint": False, "destructiveHint": False, "idempotentHint": False, "openWorldHint": False},
        handler=_handle_docker_exec,
    )
    registry.register_tool(
        name="docker_build",
        description="Build a Docker image from a Dockerfile inside an approved project folder.",
        input_schema={
            "type": "object",
            "properties": {
                "project_dir": {"type": "string"},
                "dockerfile": {"type": "string", "default": "Dockerfile"},
                "tag": {"type": "string"},
                "target": {"type": "string"},
                "no_cache": {"type": "boolean", "default": False},
                "timeout_sec": {"type": "integer", "default": 420},
            },
            "required": ["project_dir"],
        },
        annotations={"readOnlyHint": False, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
        handler=_handle_docker_build,
    )
