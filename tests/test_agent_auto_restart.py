"""Tests for LaunchAgent graceful self-restart & reload_server auto-sync."""

from __future__ import annotations

import json
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

from codeleash.agent import (
    _AGENT_RUNTIME_FILES,
    _build_restart_argv,
    call_agent_restart,
    create_agent_server,
    preflight_agent_syntax,
)
from codeleash.config import RootGuard, ServerConfig
from codeleash.registry import ToolContext
from codeleash.runner import CommandRunner
from codeleash.tools.reload import _handle_reload_server


def _write_fake_runtime_pkg(pkg_dir: Path, *, bad_file: str | None = None) -> None:
    for fname in _AGENT_RUNTIME_FILES:
        content = "VALUE = 1\n"
        if fname == bad_file:
            content = "def broken(:\n    pass\n"
        (pkg_dir / fname).write_text(content, encoding="utf-8")


def _make_config(root: Path, state_dir: Path, port: int = 0) -> ServerConfig:
    return ServerConfig(
        allowed_roots=[str(root.resolve())],
        max_timeout_sec=30,
        audit_log_path=state_dir / "audit.jsonl",
        agent_host="127.0.0.1",
        agent_port=port,
        agent_token_path=state_dir / "agent.token",
        agent_mode="auto",
    )


def _post_restart(url: str, token: str | None) -> tuple[int, dict]:
    headers = {"Content-Type": "application/json", "Accept": "application/json"}
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, data=b"{}", method="POST", headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode("utf-8"))


class TestPreflightAgentSyntax(unittest.TestCase):
    def test_preflight_passes_valid_runtime_files(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            pkg = Path(td)
            _write_fake_runtime_pkg(pkg)
            ok, err = preflight_agent_syntax(pkg)
            self.assertTrue(ok)
            self.assertIsNone(err)

    def test_preflight_fails_closed_on_syntax_error(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            pkg = Path(td)
            _write_fake_runtime_pkg(pkg, bad_file="runner.py")
            ok, err = preflight_agent_syntax(pkg)
            self.assertFalse(ok)
            self.assertIsNotNone(err)
            self.assertIn("runner.py", err or "")


class TestAgentAdminRestartEndpoint(unittest.TestCase):
    def _start_server(self, pkg_dir: Path, state_dir: Path, root: Path, on_restart):
        cfg = _make_config(root, state_dir, port=0)
        server = create_agent_server(
            cfg,
            token="secret-token",
            on_restart=on_restart,
            pkg_dir=pkg_dir,
        )
        cfg.agent_port = int(server.server_address[1])
        cfg.agent_token_path.parent.mkdir(parents=True, exist_ok=True)
        cfg.agent_token_path.write_text("secret-token", encoding="utf-8")
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        return server, cfg, t

    def test_restart_requires_bearer_auth(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            root = base / "repo"
            pkg = base / "pkg"
            state = base / "state"
            root.mkdir()
            pkg.mkdir()
            state.mkdir()
            _write_fake_runtime_pkg(pkg)
            triggered = threading.Event()
            server, cfg, _ = self._start_server(pkg, state, root, triggered.set)
            try:
                status, body = _post_restart(f"{cfg.agent_url}/admin/restart", token=None)
                self.assertEqual(status, 401)
                self.assertFalse(body["ok"])
                self.assertFalse(triggered.is_set())
            finally:
                server.shutdown()
                server.server_close()

    def test_restart_blocked_when_active_jobs_running(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            root = base / "repo"
            pkg = base / "pkg"
            state = base / "state"
            root.mkdir()
            pkg.mkdir()
            state.mkdir()
            _write_fake_runtime_pkg(pkg)
            triggered = threading.Event()
            server, cfg, _ = self._start_server(pkg, state, root, triggered.set)
            try:
                with mock.patch.object(server.agent_state.jobs, "active_job_ids", return_value=["job_abc123"]):
                    res = call_agent_restart(cfg)
                self.assertFalse(res["ok"])
                self.assertEqual(res.get("http_status"), 409)
                self.assertEqual(res.get("active_jobs"), ["job_abc123"])
                self.assertFalse(triggered.is_set())
            finally:
                server.shutdown()
                server.server_close()

    def test_restart_blocked_on_syntax_error(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            root = base / "repo"
            pkg = base / "pkg"
            state = base / "state"
            root.mkdir()
            pkg.mkdir()
            state.mkdir()
            _write_fake_runtime_pkg(pkg, bad_file="agent.py")
            triggered = threading.Event()
            server, cfg, _ = self._start_server(pkg, state, root, triggered.set)
            try:
                res = call_agent_restart(cfg)
                self.assertFalse(res["ok"])
                self.assertEqual(res.get("http_status"), 422)
                self.assertIn("agent.py", res.get("error", ""))
                self.assertFalse(triggered.is_set())
            finally:
                server.shutdown()
                server.server_close()

    def test_restart_succeeds_and_triggers_callback_when_idle(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            root = base / "repo"
            pkg = base / "pkg"
            state = base / "state"
            root.mkdir()
            pkg.mkdir()
            state.mkdir()
            _write_fake_runtime_pkg(pkg)
            triggered = threading.Event()
            server, cfg, _ = self._start_server(pkg, state, root, triggered.set)
            try:
                res = call_agent_restart(cfg)
                self.assertTrue(res["ok"])
                self.assertTrue(res["restarting"])
                self.assertTrue(triggered.wait(timeout=2.0))
                self.assertTrue(server.agent_state.restart_requested.is_set())
            finally:
                server.shutdown()
                server.server_close()

    def test_restart_blocks_new_jobs_and_runs_while_draining(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            root = base / "repo"
            pkg = base / "pkg"
            state = base / "state"
            root.mkdir()
            pkg.mkdir()
            state.mkdir()
            _write_fake_runtime_pkg(pkg)
            triggered = threading.Event()
            server, cfg, _ = self._start_server(pkg, state, root, triggered.set)
            try:
                server.agent_state.restart_requested.set()
                for path in ("/jobs/start", "/run"):
                    payload = json.dumps({"cmd": ["python3", "-V"], "cwd": str(root)}).encode("utf-8")
                    req = urllib.request.Request(
                        f"{cfg.agent_url}{path}",
                        data=payload,
                        method="POST",
                        headers={
                            "Authorization": "Bearer secret-token",
                            "Content-Type": "application/json",
                            "Accept": "application/json",
                        },
                    )
                    with self.assertRaises(urllib.error.HTTPError) as ctx_err:
                        urllib.request.urlopen(req, timeout=5)
                    self.assertEqual(ctx_err.exception.code, 503)
                    ctx_err.exception.close()
            finally:
                server.shutdown()
                server.server_close()

    def test_restart_blocked_when_in_flight_run_active(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            root = base / "repo"
            pkg = base / "pkg"
            state = base / "state"
            root.mkdir()
            pkg.mkdir()
            state.mkdir()
            _write_fake_runtime_pkg(pkg)
            triggered = threading.Event()
            server, cfg, _ = self._start_server(pkg, state, root, triggered.set)
            try:
                server.agent_state._active_runs = 1
                res = call_agent_restart(cfg)
                self.assertFalse(res["ok"])
                self.assertEqual(res.get("http_status"), 409)
                self.assertFalse(triggered.is_set())
            finally:
                server.shutdown()
                server.server_close()

    def test_build_restart_argv_preserves_module_invocation(self) -> None:
        import sys
        import types

        fake_main = types.SimpleNamespace(__spec__=types.SimpleNamespace(name="codeleash.__main__"))
        with mock.patch.dict(sys.modules, {"__main__": fake_main}):
            with mock.patch.object(sys, "argv", ["/abs/path/__main__.py", "--agent"]):
                argv = _build_restart_argv()
        self.assertEqual(argv, [sys.executable, "-m", "codeleash", "--agent"])


class TestReloadServerAutoRestart(unittest.TestCase):
    def _make_ctx(self, root: Path, state: Path) -> ToolContext:
        cfg = _make_config(root, state, port=47821)
        ctx = ToolContext(config=cfg, guard=RootGuard(cfg), runner=CommandRunner(cfg), services=None)
        ctx.on_reload = lambda **kw: {"ok": True, "reloaded_modules_count": 55}
        return ctx

    def test_reload_auto_restarts_daemon_on_fingerprint_drift(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "repo"
            state = Path(td) / "state"
            root.mkdir()
            state.mkdir()
            ctx = self._make_ctx(root, state)

            drifted = {
                "reachable": True,
                "drift_detected": True,
                "version_mismatch": False,
                "code_fingerprint_mismatch": True,
                "running_fingerprint": "1111111111111111",
                "disk_fingerprint": "2222222222222222",
                "supports_auto_restart": True,
                "reasons": ["fingerprint mismatch"],
                "remediation": "Run bash scripts/install_mac.sh",
            }
            synced = {
                "reachable": True,
                "drift_detected": False,
                "version_mismatch": False,
                "code_fingerprint_mismatch": False,
                "running_fingerprint": "2222222222222222",
                "disk_fingerprint": "2222222222222222",
                "supports_auto_restart": True,
                "reasons": [],
                "remediation": "LaunchAgent is in sync with on-disk runtime.",
            }
            with mock.patch("codeleash.agent.detect_agent_drift", side_effect=[drifted, synced]):
                with mock.patch("codeleash.agent.call_agent_restart", return_value={"ok": True, "restarting": True}) as m_restart:
                    res = _handle_reload_server({}, ctx)
            m_restart.assert_called_once()
            self.assertTrue(res["ok"])
            self.assertTrue(res["launch_agent_restarted"])
            self.assertFalse(res.get("launch_agent_drift", False))

    def test_reload_skips_auto_restart_for_legacy_daemon(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "repo"
            state = Path(td) / "state"
            root.mkdir()
            state.mkdir()
            ctx = self._make_ctx(root, state)

            legacy = {
                "reachable": True,
                "drift_detected": True,
                "version_mismatch": False,
                "code_fingerprint_mismatch": True,
                "running_fingerprint": "1111111111111111",
                "disk_fingerprint": "2222222222222222",
                "supports_auto_restart": False,
                "reasons": ["legacy daemon"],
                "remediation": "Run bash scripts/install_mac.sh",
            }
            with mock.patch("codeleash.agent.detect_agent_drift", return_value=legacy):
                with mock.patch("codeleash.agent.call_agent_restart") as m_restart:
                    res = _handle_reload_server({}, ctx)
            m_restart.assert_not_called()
            self.assertTrue(res["launch_agent_drift"])
            self.assertIn("install_mac.sh", res.get("warning", ""))

    def test_reload_surfaces_skip_reason_when_jobs_busy(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "repo"
            state = Path(td) / "state"
            root.mkdir()
            state.mkdir()
            ctx = self._make_ctx(root, state)

            drifted = {
                "reachable": True,
                "drift_detected": True,
                "version_mismatch": False,
                "code_fingerprint_mismatch": True,
                "running_fingerprint": "1111111111111111",
                "disk_fingerprint": "2222222222222222",
                "supports_auto_restart": True,
                "reasons": ["fingerprint mismatch"],
                "remediation": "Run bash scripts/install_mac.sh",
            }
            with mock.patch("codeleash.agent.detect_agent_drift", return_value=drifted):
                with mock.patch(
                    "codeleash.agent.call_agent_restart",
                    return_value={"ok": False, "http_status": 409, "error": "1 background job running"},
                ):
                    res = _handle_reload_server({}, ctx)
            self.assertTrue(res["launch_agent_drift"])
            self.assertIn("Auto-restart skipped: 1 background job running", res.get("warning", ""))


if __name__ == "__main__":
    unittest.main()
