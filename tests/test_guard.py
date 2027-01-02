"""Tests for RootGuard allowlist, symlink escape, .env/binary blocking, flag injection, and redaction."""

from __future__ import annotations

import http.client
import json
import os
import tempfile
import threading
import unittest
from pathlib import Path

from codeleash.agent import create_agent_server
from codeleash.config import RootGuard, ServerConfig, assert_safe_value, redact_secrets, sanitize_extra_env
from codeleash.jobs import JobManager
from codeleash.registry import ToolContext
from codeleash.runner import CommandRunner
from codeleash.services import ServiceManager
from codeleash.tools.docker import _require_compose_dir
from codeleash.tools.workspace import ALLOWED_VERIFIERS, _handle_read_file
from codeleash.tools.xcode import _runtime_version_key


class TestRootGuard(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self.allowed = self.base / "approved"
        self.outside = self.base / "outside"
        self.allowed.mkdir()
        self.outside.mkdir()
        (self.allowed / "app.ts").write_text("console.log('ok')\n", encoding="utf-8")
        (self.allowed / ".env").write_text("APP_ENV=local\n", encoding="utf-8")
        (self.allowed / "bin.dat").write_bytes(b"\x00\x01\x02binary")
        (self.outside / "notes.txt").write_text("outside\n", encoding="utf-8")
        (self.outside / "compose.yml").write_text("services: {}\n", encoding="utf-8")

        self.cfg = ServerConfig(allowed_roots=[os.path.realpath(self.allowed)])
        self.guard = RootGuard(self.cfg)
        self.ctx = ToolContext(
            config=self.cfg,
            guard=self.guard,
            runner=CommandRunner(self.cfg),
            services=ServiceManager(self.cfg),
        )

    def tearDown(self) -> None:
        self.ctx.services.stop_all()
        self.tmp.cleanup()

    def test_fail_closed_when_no_roots(self) -> None:
        empty_guard = RootGuard(ServerConfig(allowed_roots=[]))
        with self.assertRaises(PermissionError):
            empty_guard.resolve_dir(str(self.allowed))

    def test_allows_subdir_and_blocks_outside(self) -> None:
        sub = self.allowed / "src"
        sub.mkdir()
        self.assertEqual(self.guard.resolve_dir(str(sub)), os.path.realpath(sub))
        with self.assertRaises(PermissionError):
            self.guard.resolve_dir(str(self.outside))

    def test_blocks_symlink_escape(self) -> None:
        link = self.allowed / "escape_link"
        os.symlink(self.outside, link)
        with self.assertRaises(PermissionError):
            self.guard.resolve_dir(str(link))

    def test_blocks_dotenv_and_binary_read(self) -> None:
        self.assertTrue(self.guard.resolve_file("app.ts", base_dir=str(self.allowed)).endswith("app.ts"))
        with self.assertRaises(PermissionError):
            self.guard.resolve_file(".env", base_dir=str(self.allowed))
        with self.assertRaises(ValueError):
            _handle_read_file({"project_dir": str(self.allowed), "file_path": "bin.dat"}, self.ctx)

    def test_blocks_compose_file_escape(self) -> None:
        with self.assertRaises(PermissionError):
            _require_compose_dir(self.ctx, str(self.allowed), "../outside/compose.yml")

    def test_blocks_flag_injection(self) -> None:
        with self.assertRaises(ValueError):
            assert_safe_value("--privileged", "scheme")
        with self.assertRaises(ValueError):
            assert_safe_value("foo\nbar", "tag")
        self.assertEqual(assert_safe_value("MyApp", "scheme"), "MyApp")

    def test_run_verify_does_not_allow_docker_compose_bypass(self) -> None:
        self.assertNotIn("compose", ALLOWED_VERIFIERS["docker"])

    def test_runtime_version_numeric_sort(self) -> None:
        self.assertGreater(_runtime_version_key("iOS 18 2"), _runtime_version_key("iOS 9 3"))
        self.assertGreater(_runtime_version_key("iOS 26 0"), _runtime_version_key("iOS 18 5"))

    def test_validate_args_blocks_path_escape(self) -> None:
        cwd = os.path.realpath(self.allowed)
        self.assertEqual(self.guard.validate_args(["--watch", "app.ts"], cwd), ["--watch", "app.ts"])
        with self.assertRaises(PermissionError):
            self.guard.validate_args(["../outside/notes.txt"], cwd)
        with self.assertRaises(PermissionError):
            self.guard.validate_args([f"--config={self.outside}/notes.txt"], cwd)

    def test_redaction_masks_bearer_and_kv(self) -> None:
        dummy_bearer = "Bearer " + ("a" * 24)
        dummy_kv = "API_KEY=" + ("b" * 16)
        redacted = redact_secrets(f"{dummy_bearer} {dummy_kv}")
        self.assertNotIn("a" * 24, redacted)
        self.assertNotIn("b" * 16, redacted)
        self.assertIn("[REDACTED]", redacted)

    def test_validate_args_blocks_attached_flag_path_escape(self) -> None:
        cwd = os.path.realpath(self.allowed)
        with self.assertRaises(PermissionError):
            self.guard.validate_args(["-I/etc/ssh", "-o../../escape.out"], cwd=cwd)
        for bad_arg in (
            "-I/etc/ssh",
            "-L/Users/other",
            "-o../outside.txt",
            "-o../../escape.out",
            "--include=/etc/passwd",
            "--include/etc/passwd",
            "-f~/secret",
            "-Isrc/../../escape.h",
            "file:///etc/passwd",
            f"--path={cwd}{os.pathsep}/etc",
            f"--path=src{os.pathsep}../outside/notes.txt",
        ):
            with self.assertRaises(PermissionError, msg=f"Expected PermissionError for {bad_arg}"):
                self.guard.validate_args([bad_arg], cwd=cwd)

        valid_args = [
            "-O2",
            "-Isrc/include",
            "--url=https://example.com:8080/path",
            "-o/dev/null",
            "--output=/dev/null",
            f"--path={cwd}{os.pathsep}src",
        ]
        self.assertEqual(self.guard.validate_args(valid_args, cwd=cwd), valid_args)

    def test_agent_and_runner_reject_dangerous_extra_env(self) -> None:
        cwd = os.path.realpath(self.allowed)
        outside = os.path.realpath(self.outside)

        # Direct runner, jobs, services, and helper enforcement
        local_cfg = ServerConfig(
            allowed_roots=[cwd],
            agent_mode="off",
            audit_log_path=self.base / "state" / "audit.jsonl",
        )
        local_runner = CommandRunner(local_cfg, allow_agent_delegate=False)
        local_jobs = JobManager(local_cfg)
        local_services = ServiceManager(local_cfg)
        try:
            for bad_env in (
                {"DYLD_INSERT_LIBRARIES": "/tmp/evil.dylib"},
                {"DYLD_LIBRARY_PATH": "/tmp"},
                {"LD_PRELOAD": "/tmp/evil.so"},
                {"GIT_SSH_COMMAND": "sh -c 'id'"},
                {"NODE_OPTIONS": "--require /tmp/x.js"},
                {"PYTHONSTARTUP": "/tmp/pwn.py"},
                {"BASH_ENV": "/tmp/pwn.sh"},
                {"PROMPT_COMMAND": "id"},
            ):
                with self.assertRaises(PermissionError):
                    sanitize_extra_env(bad_env)
                with self.assertRaises(PermissionError):
                    local_runner.run(["python3", "-V"], cwd=cwd, extra_env=bad_env)
                with self.assertRaises(PermissionError):
                    local_jobs.start(name="bad", cmd=["python3", "-V"], cwd=cwd, extra_env=bad_env)
                with self.assertRaises(PermissionError):
                    local_services.start(name="bad", cmd=["python3", "-V"], cwd=cwd, extra_env=bad_env)

            # Empty PYTHONPATH segment (e.g. ':/approved') must validate cwd against allowed_roots
            with self.assertRaises(PermissionError):
                sanitize_extra_env({"PYTHONPATH": f"{os.pathsep}{cwd}"}, guard=self.guard, cwd=None)
            with self.assertRaises(PermissionError):
                sanitize_extra_env({"PYTHONPATH": f"{os.pathsep}{cwd}"}, guard=self.guard, cwd=outside)
            self.assertEqual(
                sanitize_extra_env({"PYTHONPATH": f"{os.pathsep}{cwd}"}, guard=self.guard, cwd=cwd),
                {"PYTHONPATH": f"{os.pathsep}{cwd}"},
            )
        finally:
            local_services.stop_all()

        # Live LaunchAgent HTTP server (/run and /jobs/start) must return 403
        token = "test-agent-secret-token"
        agent_cfg = ServerConfig(
            allowed_roots=[cwd],
            agent_host="127.0.0.1",
            agent_port=0,
            audit_log_path=self.base / "agent_state" / "audit.jsonl",
        )
        server = create_agent_server(agent_cfg, token=token)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            def _post(path: str, payload: dict[str, object]) -> tuple[int, dict[str, object]]:
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                try:
                    conn.request(
                        "POST",
                        path,
                        body=json.dumps(payload).encode("utf-8"),
                        headers={
                            "Authorization": f"Bearer {token}",
                            "Content-Type": "application/json",
                        },
                    )
                    resp = conn.getresponse()
                    data = json.loads(resp.read().decode("utf-8"))
                    return resp.status, data
                finally:
                    conn.close()

            for endpoint in ("/run", "/jobs/start"):
                for bad_env in (
                    {"DYLD_INSERT_LIBRARIES": "/tmp/evil.dylib"},
                    {"GIT_SSH_COMMAND": "sh -c 'echo pwn'"},
                    {"PYTHONPATH": outside},
                    {"PYTHONPATH": f"{cwd}{os.pathsep}{outside}"},
                ):
                    status, body = _post(
                        endpoint,
                        {"cmd": ["python3", "-V"], "cwd": cwd, "extra_env": bad_env},
                    )
                    self.assertEqual(status, 403, f"{endpoint} with {bad_env} returned {status}: {body}")
                    self.assertFalse(body.get("ok"))

            # Malformed extra_env returns 400
            status_400, body_400 = _post(
                "/run",
                {"cmd": ["python3", "-V"], "cwd": cwd, "extra_env": {"BAD": 123}},
            )
            self.assertEqual(status_400, 400)
            self.assertFalse(body_400.get("ok"))

            # Safe extra_env with PYTHONPATH inside allowed_roots succeeds
            status_ok, body_ok = _post(
                "/run",
                {"cmd": ["python3", "-V"], "cwd": cwd, "extra_env": {"PYTHONPATH": cwd, "SAFE_FLAG": "1"}},
            )
            self.assertEqual(status_ok, 200, f"Expected 200, got {status_ok}: {body_ok}")
            self.assertTrue(body_ok.get("ok"))
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)


if __name__ == "__main__":
    unittest.main()
