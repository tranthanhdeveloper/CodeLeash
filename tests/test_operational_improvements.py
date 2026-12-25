"""Tests for operational audit improvements: server_diagnostics, untracked files in subagent_review_prepare, and conversation_close workflow sync."""

from __future__ import annotations

import json
import subprocess
import tempfile
import unittest
from pathlib import Path

from codeleash.config import RootGuard, ServerConfig
from codeleash.registry import Registry, ToolContext
from codeleash.runner import CommandRunner
from codeleash.services import ServiceManager
from codeleash.tools import register_all_tools


class OperationalImprovementsTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name).resolve()
        self.proj = self.root / "repo"
        self.proj.mkdir()
        self.state_dir = self.root / "_state"
        self.state_dir.mkdir()

        subprocess.run(["git", "init", "-b", "main"], cwd=self.proj, check=True, capture_output=True)
        subprocess.run(["git", "config", "user.name", "Test User"], cwd=self.proj, check=True, capture_output=True)
        subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=self.proj, check=True, capture_output=True)
        (self.proj / "app.py").write_text("def hello() -> str:\n    return 'hi'\n", encoding="utf-8")
        subprocess.run(["git", "add", "app.py"], cwd=self.proj, check=True, capture_output=True)
        subprocess.run(["git", "commit", "-m", "init"], cwd=self.proj, check=True, capture_output=True)

        self.cfg = ServerConfig(
            allowed_roots=[str(self.proj)],
            audit_log_path=self.state_dir / "audit.jsonl",
            agent_mode="off",
        )
        self.guard = RootGuard(self.cfg)
        self.runner = CommandRunner(self.cfg)
        self.registry = Registry()
        register_all_tools(self.registry)
        self.ctx = ToolContext(
            config=self.cfg,
            guard=self.guard,
            runner=self.runner,
            services=ServiceManager(self.cfg),
        )

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _call(self, name: str, args: dict, _ctx: object = None) -> dict:
        spec = self.registry.get_tool(name)
        assert spec is not None, f"Tool {name} not registered"
        return spec.handler(args, self.ctx)

    def test_server_diagnostics_summarizes_audit_and_redacts_secrets(self) -> None:
        (self.state_dir / "server.log").write_text(
            "2026-12-25T10:00:00Z started | pid=123\n"
            "2026-12-25T10:01:00Z token=ghp_123456789012345678901234567890123456\n",
            encoding="utf-8",
        )
        audit_entries = [
            {"ts": 1.0, "event": "run_verify", "ok": True, "exit_code": 0},
            {"ts": 2.0, "event": "run_verify", "ok": True, "exit_code": 0},
            {"ts": 2.5, "cmd": "curl -H 'Authorization: Bearer ghp_999999999999999999999999999999999999'", "ok": True},
            {"ts": 3.0, "event": "apply_patch", "ok": False, "blocked": True, "error": "Bearer sk-secret12345678901234567890"},
        ]
        (self.state_dir / "audit.jsonl").write_text(
            "not-json-line\n" + "\n".join(json.dumps(e) for e in audit_entries) + "\n",
            encoding="utf-8",
        )

        res = self._call(
            "server_diagnostics",
            {"tail_lines": None, "audit_limit": 50, "include_telemetry": True},
            self.ctx,
        )
        self.assertTrue(res["ok"])
        self.assertEqual(res["likely_source"], "healthy_active")
        self.assertEqual(res["counts"]["starts"], 1)
        joined_log = "\n".join(res["logs"]["server_log_tail"])
        self.assertNotIn("ghp_123456789012345678901234567890123456", joined_log)

        audit = res["audit_summary"]
        self.assertTrue(audit["audit_log_exists"])
        self.assertEqual(audit["entries_scanned"], 4)
        self.assertEqual(audit["error_count"], 1)
        self.assertEqual(audit["blocked_count"], 1)
        self.assertEqual(audit["top_events"][0]["event"], "run_verify")
        self.assertEqual(audit["top_events"][0]["count"], 2)
        all_events = " ".join(e["event"] for e in audit["top_events"])
        self.assertNotIn("ghp_999999999999999999999999999999999999", all_events)
        self.assertEqual(len(audit["recent_errors"]), 1)
        self.assertNotIn("sk-secret12345678901234567890", audit["recent_errors"][0]["error"] or "")
        self.assertIn("telemetry_summary", res)

    def test_subagent_review_prepare_includes_untracked_skips_binary_and_secrets(self) -> None:
        (self.proj / "new_module.py").write_text(
            "def add(a: int, b: int) -> int:\n    return a + b\n",
            encoding="utf-8",
        )
        (self.proj / "blob.bin").write_bytes(b"\x00\x01\x02binary-data")
        (self.proj / ".env").write_text("SECRET_KEY=supersecretvalue1234567890\n", encoding="utf-8")

        res = self._call(
            "subagent_review_prepare",
            {"project_dir": str(self.proj)},
            self.ctx,
        )
        self.assertTrue(res["ok"])
        self.assertIn("new_module.py", res["untracked_files"])
        self.assertEqual(res["untracked_included_count"], 1)
        self.assertIn("+++ b/new_module.py", res["review_prompt"])
        self.assertIn("+def add(a: int, b: int) -> int:", res["review_prompt"])
        self.assertNotIn("supersecretvalue1234567890", res["review_prompt"])
        skipped_joined = " | ".join(res["untracked_skipped"])
        self.assertIn("blob.bin (binary)", skipped_joined)
        self.assertIn(".env (blocked by guard)", skipped_joined)

    def test_conversation_close_closes_linked_active_workflows(self) -> None:
        conv_res = self._call(
            "conversation_upsert",
            {"project_dir": str(self.proj), "title": "Feature work", "status": "active"},
            self.ctx,
        )
        cid = conv_res["conversation"]["conversation_id"]

        wf_res = self._call(
            "workflow_start",
            {
                "project_dir": str(self.proj),
                "conversation_id": cid,
                "goal": "Feature workflow",
                "template": "implement",
            },
            self.ctx,
        )
        self.assertTrue(wf_res["ok"])
        wf_id = wf_res["workflow"]["workflow_id"]

        # Dry-run previews active workflows without closing them
        dry = self._call(
            "conversation_close",
            {"conversation_id": cid, "status": "completed", "dry_run": True, "run_gc": False},
            self.ctx,
        )
        self.assertTrue(dry["ok"])
        self.assertEqual(len(dry["active_workflows"]), 1)
        self.assertEqual(dry["active_workflows"][0]["workflow_id"], wf_id)

        # Real close with status='archived' closes the linked workflow as 'archived' too
        closed = self._call(
            "conversation_close",
            {"conversation_id": cid, "status": "archived", "dry_run": False, "run_gc": False},
            self.ctx,
        )
        self.assertTrue(closed["ok"])
        self.assertEqual(len(closed["closed_workflows"]), 1)
        self.assertEqual(closed["closed_workflows"][0]["workflow_id"], wf_id)
        self.assertEqual(closed["closed_workflows"][0]["new_status"], "archived")

        # Active workflow_status listing no longer shows the closed workflow
        active_list = self._call(
            "workflow_status",
            {"project_dir": str(self.proj), "include_completed": False},
            self.ctx,
        )
        self.assertEqual(active_list["count"], 0)


if __name__ == "__main__":
    unittest.main()
