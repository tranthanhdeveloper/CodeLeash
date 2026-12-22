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


class TestCliRootManagement(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(os.path.realpath(self.tmp.name))
        self.repo_a = self.root / "repo_a"
        self.repo_b = self.root / "repo_b"
        self.repo_a.mkdir()
        self.repo_b.mkdir()
        self.cfg_path = self.root / "config.json"

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_add_list_and_remove_root_atomically(self) -> None:
        # Add repo_a (creates config.json cleanly if absent)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = main(["--config", str(self.cfg_path), "--add-root", str(self.repo_a)])
        self.assertEqual(rc, 0)
        res = json.loads(out.getvalue())
        self.assertTrue(res["ok"])
        self.assertEqual(res["added"], [str(self.repo_a)])
        self.assertEqual(res["allowed_roots"], [str(self.repo_a)])

        # Add repo_a again (deduplicates) + repo_b
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = main(
                ["--config", str(self.cfg_path), "--add-root", str(self.repo_a), "--add-root", str(self.repo_b)]
            )
        self.assertEqual(rc, 0)
        res = json.loads(out.getvalue())
        self.assertEqual(res["added"], [str(self.repo_b)])
        self.assertEqual(res["already_present"], [str(self.repo_a)])
        self.assertEqual(res["allowed_roots"], [str(self.repo_a), str(self.repo_b)])

        # --list-roots reflects persisted config
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = main(["--config", str(self.cfg_path), "--list-roots"])
        self.assertEqual(rc, 0)
        listed = json.loads(out.getvalue())
        self.assertEqual(listed["allowed_roots"], [str(self.repo_a), str(self.repo_b)])

        # --remove-root removes repo_a and preserves repo_b + other keys
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = main(["--config", str(self.cfg_path), "--remove-root", str(self.repo_a)])
        self.assertEqual(rc, 0)
        removed = json.loads(out.getvalue())
        self.assertEqual(removed["removed"], [str(self.repo_a)])
        self.assertEqual(removed["allowed_roots"], [str(self.repo_b)])
        saved = json.loads(self.cfg_path.read_text(encoding="utf-8"))
        self.assertEqual(saved["allowed_roots"], [str(self.repo_b)])
        self.assertEqual(saved["agent_port"], 47821)

    def test_add_root_rejects_missing_dir_and_broad_system_or_home_roots(self) -> None:
        for bad_path in (str(self.root / "does_not_exist"), "/", os.path.expanduser("~")):
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                rc = main(["--config", str(self.cfg_path), "--add-root", bad_path])
            self.assertEqual(rc, 1, f"Expected failure for {bad_path}")
            self.assertFalse(json.loads(err.getvalue())["ok"])


class TestCliDiagnose(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(os.path.realpath(self.tmp.name))
        self.state_dir = self.root / "state"
        self.state_dir.mkdir()
        self.cfg_path = self.root / "config.json"
        self.cfg_path.write_text(
            json.dumps(
                {
                    "allowed_roots": [str(self.root)],
                    "audit_log_path": str(self.state_dir / "audit.jsonl"),
                    "agent_mode": "auto",
                }
            ),
            encoding="utf-8",
        )

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_diagnose_classifies_clean_client_eof_as_client_bridge(self) -> None:
        from local_dev_mcp import __version__

        (self.state_dir / "server.log").write_text(
            "[2026-12-22T10:00:00Z] [pid=100] v4.2.1 started | roots=[]\n"
            "[2026-12-22T10:05:00Z] [pid=100] stdin reached EOF; shutting down cleanly.\n",
            encoding="utf-8",
        )
        out = io.StringIO()
        with mock.patch(
            "local_dev_mcp.cli.check_agent_health",
            return_value={"reachable": True, "ok": True, "version": __version__},
        ), contextlib.redirect_stdout(out):
            rc = main(["--config", str(self.cfg_path), "--diagnose", "--tail", "10"])

        self.assertEqual(rc, 0)
        res = json.loads(out.getvalue())
        self.assertTrue(res["ok"])
        self.assertEqual(res["likely_source"], "client_or_bridge_disconnect")
        self.assertEqual(res["counts"]["clean_eofs"], 1)

    def test_diagnose_classifies_crash_log_as_server_crash(self) -> None:
        from local_dev_mcp import __version__

        (self.state_dir / "crash.log").write_text(
            "Fatal Python error: Segmentation fault\nCurrent thread 0x0001:\n",
            encoding="utf-8",
        )
        out = io.StringIO()
        with mock.patch(
            "local_dev_mcp.cli.check_agent_health",
            return_value={"reachable": True, "ok": True, "version": __version__},
        ), contextlib.redirect_stdout(out):
            rc = main(["--config", str(self.cfg_path), "--diagnose"])

        self.assertEqual(rc, 1)
        res = json.loads(out.getvalue())
        self.assertFalse(res["ok"])
        self.assertEqual(res["likely_source"], "server_crash")
        self.assertEqual(res["counts"]["crash_log_lines"], 2)

    def test_diagnose_flags_unreachable_launch_agent_and_version_mismatch(self) -> None:
        out = io.StringIO()
        with mock.patch(
            "local_dev_mcp.cli.check_agent_health",
            return_value={"reachable": False, "error": "Connection refused"},
        ), contextlib.redirect_stdout(out):
            rc = main(["--config", str(self.cfg_path), "--diagnose"])
        self.assertEqual(rc, 1)
        self.assertEqual(json.loads(out.getvalue())["likely_source"], "launch_agent_down")

        out2 = io.StringIO()
        with mock.patch(
            "local_dev_mcp.cli.check_agent_health",
            return_value={"reachable": True, "ok": True, "version": "4.1.0"},
        ), contextlib.redirect_stdout(out2):
            rc2 = main(["--config", str(self.cfg_path), "--diagnose"])
        self.assertEqual(rc2, 0)
        res2 = json.loads(out2.getvalue())
        self.assertEqual(res2["likely_source"], "stale_daemon")
        self.assertTrue(res2["agent"]["version_mismatch"])


if __name__ == "__main__":
    unittest.main()
