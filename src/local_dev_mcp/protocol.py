"""MCP JSON-RPC 2.0 stdio transport with threaded dispatch, progress, and cancellation."""

from __future__ import annotations

import json
import signal
import sys
import threading
from typing import Any, TextIO

from . import SERVER_NAME, SUPPORTED_PROTOCOLS, __version__
from .config import RootGuard, ServerConfig
from .jobs import JobManager
from .registry import Registry, ToolContext
from .runner import CommandRunner, log_stderr
from .services import ServiceManager


class MCPServer:
    def __init__(
        self,
        config: ServerConfig,
        registry: Registry,
        *,
        stdin: TextIO | None = None,
        stdout: TextIO | None = None,
    ) -> None:
        self.config = config
        self.guard = RootGuard(config)
        self.runner = CommandRunner(config)
        self.services = ServiceManager(config)
        self.jobs = JobManager(config)
        self.registry = registry
        self.stdin = stdin or sys.stdin
        self.stdout = stdout or sys.stdout
        self._stdout_lock = threading.Lock()

    def send_json(self, msg: dict[str, Any]) -> None:
        line = json.dumps(msg, ensure_ascii=False) + "\n"
        with self._stdout_lock:
            self.stdout.write(line)
            self.stdout.flush()

    def send_result(self, req_id: Any, result: Any) -> None:
        self.send_json({"jsonrpc": "2.0", "id": req_id, "result": result})

    def send_error(self, req_id: Any, code: int, message: str) -> None:
        self.send_json({"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}})

    def send_progress(
        self,
        token: str | int | None,
        progress: float,
        message: str,
        total: float | None = None,
    ) -> None:
        if token is None:
            return
        params: dict[str, Any] = {
            "progressToken": token,
            "progress": progress,
            "message": message,
        }
        if total is not None:
            params["total"] = total
        self.send_json({"jsonrpc": "2.0", "method": "notifications/progress", "params": params})

    def handle_message(self, msg: dict[str, Any], *, threaded: bool = True) -> None:
        method = msg.get("method")
        req_id = msg.get("id")
        params = msg.get("params") or {}

        if method == "initialize":
            client_proto = params.get("protocolVersion")
            negotiated = (
                client_proto if client_proto in SUPPORTED_PROTOCOLS else SUPPORTED_PROTOCOLS[0]
            )
            self.send_result(
                req_id,
                {
                    "protocolVersion": negotiated,
                    "capabilities": {
                        "tools": {"listChanged": False},
                        "resources": {"subscribe": False, "listChanged": False},
                        "prompts": {"listChanged": False},
                    },
                    "serverInfo": {"name": SERVER_NAME, "version": __version__},
                },
            )
            return

        if method == "notifications/initialized":
            return

        if method == "notifications/cancelled":
            target_id = params.get("requestId")
            if target_id is not None:
                self.runner.cancel(target_id)
            return

        if method == "ping":
            self.send_result(req_id, {})
            return

        if method == "tools/list":
            self.send_result(req_id, {"tools": self.registry.list_tools()})
            return

        if method == "prompts/list":
            self.send_result(req_id, {"prompts": self.registry.list_prompts()})
            return

        if method == "prompts/get":
            name = params.get("name", "")
            spec = self.registry.get_prompt(name)
            if spec is None:
                self.send_error(req_id, -32602, f"Unknown prompt: {name}")
                return
            try:
                messages = spec.handler(params.get("arguments") or {})
                self.send_result(
                    req_id,
                    {"description": spec.description, "messages": messages},
                )
            except Exception as exc:
                self.send_error(req_id, -32000, f"Prompt render failed: {exc}")
            return

        if method == "resources/list":
            self.send_result(req_id, {"resources": self.registry.list_resources()})
            return

        if method == "resources/read":
            uri = params.get("uri", "")
            spec = self.registry.get_resource(uri)
            if spec is None:
                self.send_error(req_id, -32602, f"Unknown resource URI: {uri}")
                return
            try:
                ctx = ToolContext(
                    config=self.config,
                    guard=self.guard,
                    runner=self.runner,
                    services=self.services,
                    jobs=self.jobs,
                    req_id=req_id,
                )
                payload = spec.handler(ctx)
                self.send_result(
                    req_id,
                    {
                        "contents": [
                            {
                                "uri": spec.uri,
                                "mimeType": spec.mime_type,
                                "text": json.dumps(payload, indent=2, ensure_ascii=False),
                            }
                        ]
                    },
                )
            except Exception as exc:
                self.send_error(req_id, -32000, f"Resource read failed: {exc}")
            return

        if method == "tools/call":
            if threaded:
                threading.Thread(
                    target=self._dispatch_tool_call,
                    args=(req_id, params),
                    daemon=True,
                ).start()
            else:
                self._dispatch_tool_call(req_id, params)
            return

        if req_id is not None:
            self.send_error(req_id, -32601, f"Method not found: {method}")

    def _dispatch_tool_call(self, req_id: Any, params: dict[str, Any]) -> None:
        name = params.get("name", "")
        arguments = params.get("arguments") or {}
        meta = params.get("_meta") or {}
        progress_token = meta.get("progressToken")

        spec = self.registry.get_tool(name)
        if spec is None:
            self.send_error(req_id, -32602, f"Unknown tool: {name}")
            return

        ctx = ToolContext(
            config=self.config,
            guard=self.guard,
            runner=self.runner,
            services=self.services,
            jobs=self.jobs,
            req_id=req_id,
            on_progress=lambda p, m, t=None: self.send_progress(progress_token, p, m, t),
        )
        try:
            payload = spec.handler(arguments, ctx)
            is_err = not bool(payload.get("ok", True))
            self.send_result(
                req_id,
                {
                    "content": [
                        {"type": "text", "text": json.dumps(payload, indent=2, ensure_ascii=False)}
                    ],
                    "structuredContent": payload,
                    "isError": is_err,
                },
            )
        except Exception as exc:
            err_payload = {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
            self.send_result(
                req_id,
                {
                    "content": [
                        {"type": "text", "text": json.dumps(err_payload, indent=2, ensure_ascii=False)}
                    ],
                    "structuredContent": err_payload,
                    "isError": True,
                },
            )

    def shutdown(self) -> None:
        self.runner.cancel_all()
        self.services.stop_all()
        self.jobs.cancel_all()

    def serve_forever(self) -> None:
        def _on_signal(signum: int, _frame: Any) -> None:
            log_stderr(f"Received signal {signum}, shutting down child processes...")
            self.shutdown()
            raise SystemExit(0)

        for sig in (signal.SIGTERM, signal.SIGINT):
            try:
                signal.signal(sig, _on_signal)
            except Exception:
                pass

        log_stderr(
            f"v{__version__} started | roots={self.config.allowed_roots} | "
            f"developer_dir={self.config.developer_dir}"
        )
        try:
            for raw_line in self.stdin:
                line = raw_line.strip()
                if not line:
                    continue
                try:
                    msg = json.loads(line)
                except json.JSONDecodeError as exc:
                    self.send_error(None, -32700, f"Parse error: {exc}")
                    continue
                self.handle_message(msg, threaded=True)
        finally:
            self.shutdown()
