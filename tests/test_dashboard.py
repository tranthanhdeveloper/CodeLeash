"""Unit tests for the local CodeLeash Mission Control Web Dashboard."""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from codeleash.config import ServerConfig
from codeleash.dashboard import (
    DASHBOARD_HTML,
    DashboardServer,
    build_dashboard_snapshot,
    dashboard_status,
    start_dashboard_daemon,
    stop_dashboard_daemon,
)
from codeleash.gc import temp_screenshots_dir
from codeleash.workflow import WorkflowStore


class TestDashboard(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="codeleash_dash_test_")
        self.root = Path(self._tmp.name).resolve()
        self.state_dir = self.root / "state"
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.repo = self.root / "repo"
        self.repo.mkdir(parents=True, exist_ok=True)
        self.cfg = ServerConfig(
            allowed_roots=[str(self.repo)],
            audit_log_path=self.state_dir / "audit.jsonl",
        )

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_dashboard_http_endpoints_and_security(self) -> None:
        store = WorkflowStore(state_dir=self.state_dir)
        store.upsert_spec(
            project_dir=str(self.repo),
            conversation_id="conv_dash_1",
            problem_statement="Observe tasks visually",
            acceptance_criteria=[{"id": "AC-1", "title": "Shows lifecycle stepper"}],
            status="approved",
        )
        store.upsert_task(
            project_dir=str(self.repo),
            conversation_id="conv_dash_1",
            title="Build UI",
            status="in_progress",
            gate_level="hard_gate",
        )
        jobs_dir = self.state_dir / "jobs"
        jobs_dir.mkdir(parents=True, exist_ok=True)
        (jobs_dir / "job_12345_abc.json").write_text(
            json.dumps(
                {
                    "job_id": "job_12345_abc",
                    "name": "unit-suite",
                    "cmd": ["python3", "-m", "unittest"],
                    "status": "done",
                    "exit_code": 0,
                    "started_at": 100.0,
                    "finished_at": 105.0,
                }
            ),
            encoding="utf-8",
        )
        (jobs_dir / "job_12345_abc.log").write_text("line 1\nALL TESTS OK\n", encoding="utf-8")

        snap = build_dashboard_snapshot(self.cfg, include_agent_health=False)
        self.assertTrue(snap["ok"])
        self.assertEqual(snap["kpis"]["active_conversations"], 1)
        self.assertEqual(snap["kpis"]["open_tasks"], 1)
        self.assertEqual(snap["conversations"][0]["lifecycle_phase"], "critique")

        srv = DashboardServer(self.cfg, port=0)
        url, _port = srv.start_background()
        try:
            with urlopen(f"{url}/", timeout=5) as resp:
                html = resp.read().decode("utf-8")
                self.assertEqual(resp.status, 200)
                self.assertIn("CodeLeash Mission Control", html)
                self.assertIn("renderDagSvg", html)
                self.assertIn("dag-arrow", html)
                self.assertIn(srv.csrf_token, html)

            with urlopen(f"{url}/api/health", timeout=5) as resp:
                hdata = json.loads(resp.read().decode("utf-8"))
                self.assertTrue(hdata["ok"])
                self.assertEqual(hdata["pid"], os.getpid())

            with urlopen(f"{url}/api/snapshot", timeout=5) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                self.assertTrue(data["ok"])
                self.assertEqual(len(data["jobs"]), 1)
                self.assertEqual(data["jobs"][0]["command"], ["python3", "-m", "unittest"])

            with urlopen(f"{url}/api/conversations/conv_dash_1", timeout=5) as resp:
                conv_data = json.loads(resp.read().decode("utf-8"))
                self.assertTrue(conv_data["ok"])
                self.assertEqual(conv_data["lifecycle"]["phase"], "critique")

            # Verify JS log join uses actual newline escape (not double-escaped '\\n')
            self.assertIn(".join('\\n')", DASHBOARD_HTML)
            self.assertNotIn(".join('\\\\n')", DASHBOARD_HTML)

            # Invalid ?tail= must safely fall back instead of 500
            with urlopen(f"{url}/api/jobs/job_12345_abc/logs?tail=notanint", timeout=5) as resp:
                log_data = json.loads(resp.read().decode("utf-8"))
                self.assertTrue(log_data["ok"])
                self.assertIn("ALL TESTS OK", log_data["lines"])

            # Path traversal in job_id must be rejected (404)
            with self.assertRaises(HTTPError) as ctx:
                urlopen(f"{url}/api/jobs/..%2F..%2Fetc%2Fpasswd/logs", timeout=5)
            self.assertEqual(ctx.exception.code, 404)
        finally:
            srv.stop()

    def test_dashboard_post_actions_csrf_gc_and_job_cancel(self) -> None:
        self.cfg.agent_mode = "off"
        # Seed an expired temp screenshot for GC
        shots = temp_screenshots_dir(self.state_dir)
        shots.mkdir(parents=True, exist_ok=True)
        old_shot = shots / "old.png"
        old_shot.write_bytes(b"x" * 128)
        old_ts = time.time() - (10 * 86400)
        os.utime(old_shot, (old_ts, old_ts))

        # Seed a real running subprocess job
        proc = subprocess.Popen(
            [sys.executable, "-c", "import time; time.sleep(30)"],
            start_new_session=True,
        )
        jobs_dir = self.state_dir / "jobs"
        jobs_dir.mkdir(parents=True, exist_ok=True)
        meta_path = jobs_dir / "job_cancel_test1.json"
        meta_path.write_text(
            json.dumps({"job_id": "job_cancel_test1", "name": "sleepy", "status": "running", "pid": proc.pid, "started_at": time.time()}),
            encoding="utf-8",
        )

        srv = DashboardServer(self.cfg, port=0)
        url, _port = srv.start_background()
        try:
            # Missing CSRF must fail with 403
            req_no_csrf = Request(f"{url}/api/gc/run", data=b"{}", method="POST", headers={"Content-Type": "application/json"})
            with self.assertRaises(HTTPError) as ctx_403:
                urlopen(req_no_csrf, timeout=5)
            self.assertEqual(ctx_403.exception.code, 403)

            # Valid CSRF runs GC and reclaims old_shot
            req_gc = Request(
                f"{url}/api/gc/run",
                data=json.dumps({"dry_run": False}).encode("utf-8"),
                method="POST",
                headers={"Content-Type": "application/json", "X-CodeLeash-CSRF": srv.csrf_token},
            )
            with urlopen(req_gc, timeout=5) as resp:
                gc_res = json.loads(resp.read().decode("utf-8"))
                self.assertTrue(gc_res["ok"])
                self.assertGreaterEqual(gc_res["total_deleted"], 1)
            self.assertFalse(old_shot.exists())

            # Valid CSRF cancels running job
            req_cancel = Request(
                f"{url}/api/jobs/job_cancel_test1/cancel",
                data=b"{}",
                method="POST",
                headers={"Content-Type": "application/json", "X-CodeLeash-CSRF": srv.csrf_token},
            )
            with urlopen(req_cancel, timeout=5) as resp:
                cancel_res = json.loads(resp.read().decode("utf-8"))
                self.assertTrue(cancel_res["ok"])
                self.assertEqual(cancel_res["status"], "cancelled")
            proc.wait(timeout=5)
            updated_meta = json.loads(meta_path.read_text(encoding="utf-8"))
            self.assertEqual(updated_meta["status"], "cancelled")
        finally:
            if proc.poll() is None:
                proc.terminate()
                proc.wait(timeout=3)
            srv.stop()

    def test_dashboard_background_daemon_start_idempotent_status_and_stop(self) -> None:
        # Pick an ephemeral free localhost port
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", 0))
            port = int(s.getsockname()[1])

        cfg_file = self.root / "config.json"
        cfg_file.write_text(
            json.dumps(
                {
                    "allowed_roots": [str(self.repo)],
                    "audit_log_path": str(self.state_dir / "audit.jsonl"),
                    "agent_mode": "off",
                }
            ),
            encoding="utf-8",
        )
        self.cfg.config_path = cfg_file
        try:
            started = start_dashboard_daemon(self.cfg, port=port, open_browser=False, config_path=str(cfg_file))
            self.assertTrue(started["ok"], msg=str(started))
            self.assertTrue(started["running"])
            self.assertFalse(started["already_running"])
            pid = started["pid"]

            st = dashboard_status(self.cfg, port=port)
            self.assertTrue(st["running"])
            self.assertEqual(st["pid"], pid)

            # Calling start again must be idempotent (reuse existing daemon, same PID)
            again = start_dashboard_daemon(self.cfg, port=port, open_browser=False, config_path=str(cfg_file))
            self.assertTrue(again["ok"])
            self.assertTrue(again["already_running"])
            self.assertEqual(again["pid"], pid)

            stopped = stop_dashboard_daemon(self.cfg, port=port)
            self.assertTrue(stopped["ok"])
            self.assertTrue(stopped["stopped"])

            after = dashboard_status(self.cfg, port=port)
            self.assertFalse(after["running"])
        finally:
            stop_dashboard_daemon(self.cfg, port=port)

    def test_dashboard_tail_audit_and_repo_context_overview(self) -> None:
        # Write a >70KB audit.jsonl to verify O(1) tail-seek reads latest entries accurately
        audit_path = self.state_dir / "audit.jsonl"
        filler = json.dumps({"tool": "old_tool", "exit_code": 0, "duration_sec": 0.1, "pad": "x" * 200}) + "\n"
        latest = json.dumps({"tool": "latest_verified_tool", "exit_code": 0, "duration_sec": 0.42}) + "\n"
        audit_path.write_text(filler * 400 + latest, encoding="utf-8")

        (self.repo / ".codeleash" / "runbooks").mkdir(parents=True, exist_ok=True)
        (self.repo / ".codeleash" / "runbooks" / "deploy.md").write_text("---\nname: deploy\n---\nCheck staging first.\n", encoding="utf-8")
        self.cfg.subagent_review_gate = "on"

        snap = build_dashboard_snapshot(self.cfg, include_agent_health=False)
        self.assertTrue(snap["ok"])
        self.assertEqual(snap["server"]["subagent_review_gate"], "on")
        self.assertEqual(snap["audit_recent"][0]["tool"], "latest_verified_tool")
        self.assertEqual(len(snap["repo_contexts"]), 1)
        rc = snap["repo_contexts"][0]
        self.assertEqual(rc["subagent_review_gate"], "on")
        self.assertEqual(rc["runbooks_count"], 1)
        self.assertIn("deploy", rc["runbook_names"])
        self.assertIn("policy_exists", rc)
        self.assertIn("autonomy_mode", rc)
        self.assertIn("sandbox_mode", rc)
        self.assertIn("visibilitychange", DASHBOARD_HTML)
        self.assertIn("repoContextsBox", DASHBOARD_HTML)

    def test_dashboard_ui_is_english_only_and_modular(self) -> None:
        import re
        from codeleash.dashboard_ui import DASHBOARD_HTML as UI_HTML
        from codeleash.telemetry import evaluate_gate_decision

        self.assertIs(DASHBOARD_HTML, UI_HTML)
        self.assertIn('<html lang="en">', DASHBOARD_HTML)
        self.assertIn("Work &amp; Lifecycle", DASHBOARD_HTML)
        self.assertIn("System &amp; Repo Standards", DASHBOARD_HTML)
        self.assertIn("rootSwitcherBar", DASHBOARD_HTML)
        self.assertIn("globalDefaultsCard", DASHBOARD_HTML)
        self.assertIn("renderTasksSection", DASHBOARD_HTML)
        self.assertNotIn("tab-tasks", DASHBOARD_HTML)
        self.assertIn("convFilterBar", DASHBOARD_HTML)
        self.assertIn("table-wrap", DASHBOARD_HTML)
        self.assertIn("Gate Telemetry &amp; Tuning (14d)", DASHBOARD_HTML)

        vi_re = re.compile(r"[àáạảãâầấậẩẫăằắặẳẵèéẹẻẽêềếệểễìíịỉĩòóọỏõôồốộổỗơờớợởỡùúụủũưừứựửữỳýỵỷỹđÀÁẠẢÃÂẦẤẬẨẪĂẰẮẶẲẴÈÉẸẺẼÊỀẾỆỂỄÌÍỊỈĨÒÓỌỎÕÔỒỐỘỔỖƠỜỚỢỞỠÙÚỤỦŨƯỪỨỰỬỮỲÝỴỶỸĐ]")
        self.assertIsNone(vi_re.search(DASHBOARD_HTML), msg="Found non-English Vietnamese characters in DASHBOARD_HTML")

        for mode in ("off", "tiered", "strict"):
            for sample in (
                {"conversations_count": 1},
                {"conversations_count": 10, "post_commit_fixup_rate": 0.0, "patch_churn_ratio": 1.0, "avg_test_fix_loops": 0.5, "unplanned_scope_drift": 0.0, "deja_vu_rate": 0.0, "gate_overhead_rate": 0.05, "compliance_theater_index": 0.0},
                {"conversations_count": 10, "post_commit_fixup_rate": 0.30, "patch_churn_ratio": 4.0, "avg_test_fix_loops": 3.0, "unplanned_scope_drift": 0.4, "deja_vu_rate": 0.2, "gate_overhead_rate": 0.05, "compliance_theater_index": 0.0},
                {"conversations_count": 10, "post_commit_fixup_rate": 0.30, "patch_churn_ratio": 1.0, "avg_test_fix_loops": 1.0, "unplanned_scope_drift": 0.0, "deja_vu_rate": 0.0, "gate_overhead_rate": 0.50, "compliance_theater_index": 0.8},
            ):
                dec = evaluate_gate_decision(sample, mode)
                self.assertIsNone(vi_re.search(str(dec.get("label", ""))), msg=str(dec))
                self.assertIsNone(vi_re.search(str(dec.get("reason", ""))), msg=str(dec))

    def test_dashboard_repo_overview_detects_mcp_policy_and_sandbox(self) -> None:
        (self.repo / ".mcp-policy.json").write_text(
            json.dumps(
                {
                    "sandbox": {"enabled": True, "allow_network": False},
                    "required_pipelines": [
                        {"id": "py-unit", "globs": ["src/**"], "pipelines": ["unit_tests"]},
                        {"id": "py-lint", "globs": ["tests/**"], "pipelines": ["lint_check", "unit_tests"]},
                    ],
                }
            ),
            encoding="utf-8",
        )
        snap = build_dashboard_snapshot(self.cfg, include_agent_health=False)
        self.assertTrue(snap["ok"])
        self.assertEqual(len(snap["repo_contexts"]), 1)
        rc = snap["repo_contexts"][0]
        self.assertTrue(rc["policy_exists"])
        self.assertEqual(rc["sandbox_mode"], "on")
        self.assertEqual(rc["required_pipelines_count"], 2)

    def test_dashboard_blocks_dns_rebinding_host_and_foreign_origin(self) -> None:
        import http.client

        self.cfg.agent_mode = "off"
        srv = DashboardServer(self.cfg, port=0)
        _url, port = srv.start_background()
        try:
            for path in ("/", "/api/snapshot"):
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                try:
                    conn.request("GET", path, headers={"Host": f"attacker.com:{port}"})
                    resp = conn.getresponse()
                    body = resp.read().decode("utf-8", errors="replace")
                    self.assertEqual(resp.status, 403, msg=f"Expected 403 for Host rebinding on {path}")
                    self.assertNotIn(srv.csrf_token, body)
                finally:
                    conn.close()

            # Valid CSRF token but foreign Origin must be rejected with 403
            conn_post = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            try:
                conn_post.request(
                    "POST",
                    "/api/gc/run",
                    body=b'{"dry_run": true}',
                    headers={
                        "Host": f"127.0.0.1:{port}",
                        "Origin": "http://attacker.com",
                        "Content-Type": "application/json",
                        "X-CodeLeash-CSRF": srv.csrf_token,
                    },
                )
                resp_post = conn_post.getresponse()
                resp_post.read()
                self.assertEqual(resp_post.status, 403)
            finally:
                conn_post.close()

            # Valid loopback Host + Origin with valid CSRF must succeed
            conn_ok = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            try:
                conn_ok.request(
                    "POST",
                    "/api/gc/run",
                    body=b'{"dry_run": true}',
                    headers={
                        "Host": f"localhost:{port}",
                        "Origin": f"http://localhost:{port}",
                        "Content-Type": "application/json",
                        "X-CodeLeash-CSRF": srv.csrf_token,
                    },
                )
                resp_ok = conn_ok.getresponse()
                resp_ok.read()
                self.assertEqual(resp_ok.status, 200)
            finally:
                conn_ok.close()
        finally:
            srv.stop()


if __name__ == "__main__":
    unittest.main()
