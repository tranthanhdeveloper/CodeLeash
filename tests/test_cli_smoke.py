"""Unit tests for the CLI --smoke-test command and run_smoke_test()."""

from __future__ import annotations

import contextlib
import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from local_dev_mcp.cli import main, run_smoke_test
from local_dev_mcp.config import ServerConfig


class TestCliSmokeTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(os.path.realpath(self.tmp.name))
        self.allowed_repo = self.root / "allowed_repo"
        self.allowed_repo.mkdir(parents=True, exist_ok=True)
        self.outside_dir = self.root / "outside_dir"
        self.outside_dir.mkdir(parents=True, exist_ok=True)
        self.state_dir = self.root / "_state"
        self.state_dir.mkdir(parents=True, exist_ok=True)

        self.cfg = ServerConfig(
            allowed_roots=[str(self.allowed_repo)],
            audit_log_path=self.state_dir / "audit.jsonl",
            agent_mode="always",
        )

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_smoke_test_passes_and_falls_back_when_cwd_hint_outside_roots(self) -> None:
        captured_payloads: list[dict] = []

        def _fake_start(_cfg, payload, timeout_sec=15):
            captured_payloads.append(payload)
            return {
                "ok": True,
                "job_id": "job_1797900001_abc123",
                "status": "running",
                "execution_backend": "launch_agent",
            }

        def _fake_status(_cfg, job_id, *, wait_sec=25, tail_lines=80):
            return {
                "ok": True,
                "job_id": job_id,
                "status": "done",
                "exit_code": 0,
                "execution_backend": "launch_agent",
                "tail_logs": ["Python 3.13.0"],
            }

        stdout_buf = io.StringIO()
        stderr_buf = io.StringIO()
        with mock.patch("local_dev_mcp.cli.check_agent_health", return_value={"reachable": True, "ok": True}), mock.patch(
            "local_dev_mcp.cli.call_agent_job_start", side_effect=_fake_start
        ), mock.patch("local_dev_mcp.agent.call_agent_job_status", side_effect=_fake_status), contextlib.redirect_stdout(
            stdout_buf
        ), contextlib.redirect_stderr(
            stderr_buf
        ):
            rc = run_smoke_test(self.cfg, cwd_hint=str(self.outside_dir))

        self.assertEqual(rc, 0)
        self.assertEqual(stderr_buf.getvalue(), "")
        self.assertEqual(len(captured_payloads), 1)
        self.assertEqual(captured_payloads[0]["cwd"], str(self.allowed_repo))
        parsed = json.loads(stdout_buf.getvalue())
        self.assertTrue(parsed["ok"])
        self.assertEqual(parsed["job_id"], "job_1797900001_abc123")
        self.assertEqual(parsed["execution_backend"], "launch_agent")

    def test_smoke_test_fails_when_agent_unreachable(self) -> None:
        stderr_buf = io.StringIO()
        with mock.patch(
            "local_dev_mcp.cli.check_agent_health", return_value={"reachable": False, "error": "refused"}
        ), contextlib.redirect_stderr(stderr_buf):
            rc = run_smoke_test(self.cfg, cwd_hint=str(self.allowed_repo))

        self.assertEqual(rc, 1)
        parsed = json.loads(stderr_buf.getvalue())
        self.assertFalse(parsed["ok"])
        self.assertEqual(parsed["stage"], "health")

    def test_smoke_test_fails_when_no_allowed_roots(self) -> None:
        empty_cfg = ServerConfig(
            allowed_roots=[],
            audit_log_path=self.state_dir / "audit.jsonl",
            agent_mode="always",
        )
        stderr_buf = io.StringIO()
        with mock.patch(
            "local_dev_mcp.cli.check_agent_health", return_value={"reachable": True, "ok": True}
        ), contextlib.redirect_stderr(stderr_buf):
            rc = run_smoke_test(empty_cfg, cwd_hint=str(self.outside_dir))

        self.assertEqual(rc, 1)
        parsed = json.loads(stderr_buf.getvalue())
        self.assertFalse(parsed["ok"])
        self.assertEqual(parsed["stage"], "resolve_cwd")

    def test_smoke_test_fails_when_job_start_fails(self) -> None:
        stderr_buf = io.StringIO()
        with mock.patch(
            "local_dev_mcp.cli.check_agent_health", return_value={"reachable": True, "ok": True}
        ), mock.patch(
            "local_dev_mcp.cli.call_agent_job_start", return_value={"ok": False, "http_status": 403, "error": "denied"}
        ), contextlib.redirect_stderr(stderr_buf):
            rc = run_smoke_test(self.cfg, cwd_hint=str(self.allowed_repo))

        self.assertEqual(rc, 1)
        parsed = json.loads(stderr_buf.getvalue())
        self.assertFalse(parsed["ok"])
        self.assertEqual(parsed["stage"], "job_start")

    def test_smoke_test_fails_when_job_exit_code_nonzero(self) -> None:
        stderr_buf = io.StringIO()
        with mock.patch(
            "local_dev_mcp.cli.check_agent_health", return_value={"reachable": True, "ok": True}
        ), mock.patch(
            "local_dev_mcp.cli.call_agent_job_start",
            return_value={"ok": True, "job_id": "job_1797900002_def456", "status": "running"},
        ), mock.patch(
            "local_dev_mcp.agent.call_agent_job_status",
            return_value={
                "ok": False,
                "job_id": "job_1797900002_def456",
                "status": "done",
                "exit_code": 2,
                "execution_backend": "launch_agent",
            },
        ), contextlib.redirect_stderr(stderr_buf):
            rc = run_smoke_test(self.cfg, cwd_hint=str(self.allowed_repo))

        self.assertEqual(rc, 1)
        parsed = json.loads(stderr_buf.getvalue())
        self.assertFalse(parsed["ok"])
        self.assertEqual(parsed["stage"], "job_status")
        self.assertEqual(parsed["exit_code"], 2)

    def test_cli_main_smoke_test_flag(self) -> None:
        config_file = self.root / "config.json"
        config_file.write_text(
            json.dumps(
                {
                    "allowed_roots": [str(self.allowed_repo)],
                    "agent_mode": "always",
                }
            ),
            encoding="utf-8",
        )
        stdout_buf = io.StringIO()
        with mock.patch(
            "local_dev_mcp.cli.check_agent_health", return_value={"reachable": True, "ok": True}
        ), mock.patch(
            "local_dev_mcp.cli.call_agent_job_start",
            return_value={"ok": True, "job_id": "job_1797900003_999aaa", "status": "running"},
        ), mock.patch(
            "local_dev_mcp.agent.call_agent_job_status",
            return_value={
                "ok": True,
                "job_id": "job_1797900003_999aaa",
                "status": "done",
                "exit_code": 0,
                "execution_backend": "launch_agent",
            },
        ), contextlib.redirect_stdout(stdout_buf):
            rc = main(["--config", str(config_file), "--smoke-test", "--cwd", str(self.allowed_repo)])

        self.assertEqual(rc, 0)
        parsed = json.loads(stdout_buf.getvalue())
        self.assertTrue(parsed["ok"])
        self.assertEqual(parsed["job_id"], "job_1797900003_999aaa")


if __name__ == "__main__":
    unittest.main()
