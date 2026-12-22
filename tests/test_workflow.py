"""Unit tests for v3.8.0 Agentic Workflow Engine, Circuit Breaker, and next_action directives."""

from __future__ import annotations

import io
import json
import os
import tempfile
import unittest
from pathlib import Path

from local_dev_mcp.cli import build_registry
from local_dev_mcp.config import ServerConfig
from local_dev_mcp.protocol import MCPServer


class TestWorkflowAndNextAction(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(os.path.realpath(self.tmp.name))
        self.root = self.base / "proj"
        self.root.mkdir(parents=True, exist_ok=True)
        self.state = self.base / "state"
        self.state.mkdir(parents=True, exist_ok=True)

        self.cfg = ServerConfig(
            allowed_roots=[str(self.root)],
            audit_log_path=self.state / "audit.jsonl",
            agent_mode="off",
        )
        self.registry = build_registry()
        self.out = io.StringIO()
        self.server = MCPServer(self.cfg, self.registry, stdout=self.out)

    def tearDown(self) -> None:
        self.server.shutdown()
        self.tmp.cleanup()

    def _call(self, name: str, arguments: dict) -> dict:
        self.out.seek(0)
        self.out.truncate(0)
        self.server.handle_message(
            {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": arguments}},
            threaded=False,
        )
        return json.loads(self.out.getvalue().strip())["result"]["structuredContent"]

    def _read_resource(self, uri: str) -> dict:
        self.out.seek(0)
        self.out.truncate(0)
        self.server.handle_message(
            {"jsonrpc": "2.0", "id": 2, "method": "resources/read", "params": {"uri": uri}},
            threaded=False,
        )
        text = json.loads(self.out.getvalue().strip())["result"]["contents"][0]["text"]
        return json.loads(text)

    def test_implement_workflow_full_lifecycle(self) -> None:
        started = self._call(
            "workflow_start",
            {"project_dir": str(self.root), "goal": "Add pagination", "template": "implement"},
        )
        self.assertTrue(started["ok"])
        wf = started["workflow"]
        wf_id = wf["workflow_id"]
        self.assertEqual(wf["status"], "active")
        self.assertEqual(wf["progress"], "0/6")
        self.assertFalse(wf["requires_user_decision"])
        self.assertEqual(wf["next_action"]["action"], "execute_step")
        self.assertFalse(wf["next_action"]["ask_user"])
        self.assertEqual(wf["next_action"]["step_id"], "discover")

        # Live resource dev://workflows/active lists the active workflow
        res_data = self._read_resource("dev://workflows/active")
        self.assertEqual(res_data["count"], 1)
        self.assertEqual(res_data["workflows"][0]["workflow_id"], wf_id)

        # Advance through all 6 steps
        for expected_step in ("discover", "reuse_check", "implement_patch", "verify", "compliance_audit", "final_review"):
            adv = self._call(
                "workflow_advance",
                {"workflow_id": wf_id, "step_id": expected_step, "outcome": "done", "note": f"Finished {expected_step}"},
            )
            self.assertTrue(adv["ok"])
            wf = adv["workflow"]

        self.assertEqual(wf["status"], "completed")
        self.assertEqual(wf["progress"], "6/6")
        self.assertEqual(wf["next_action"]["action"], "report_to_user")

        # Completed workflow no longer appears in active resource
        after_res = self._read_resource("dev://workflows/active")
        self.assertEqual(after_res["count"], 0)

    def test_circuit_breaker_trips_at_max_retries(self) -> None:
        started = self._call(
            "workflow_start",
            {"project_dir": str(self.root), "goal": "Fix flaky test", "template": "bugfix", "max_retries": 2},
        )
        wf_id = started["workflow"]["workflow_id"]

        # 1st failure -> retry_step, ask_user=False
        fail1 = self._call(
            "workflow_advance",
            {"workflow_id": wf_id, "outcome": "failed", "error": "AssertionError"},
        )
        self.assertTrue(fail1["ok"])
        wf1 = fail1["workflow"]
        self.assertEqual(wf1["status"], "active")
        self.assertFalse(wf1["requires_user_decision"])
        self.assertEqual(wf1["next_action"]["action"], "retry_step")
        self.assertEqual(wf1["next_action"]["attempts_remaining"], 1)
        self.assertFalse(wf1["next_action"]["ask_user"])

        # 2nd failure -> circuit breaker trips, ask_user=True
        fail2 = self._call(
            "workflow_advance",
            {"workflow_id": wf_id, "outcome": "failed", "error": "Still failing"},
        )
        self.assertTrue(fail2["ok"])
        wf2 = fail2["workflow"]
        self.assertEqual(wf2["status"], "blocked")
        self.assertTrue(wf2["requires_user_decision"])
        self.assertEqual(wf2["next_action"]["action"], "ask_user")
        self.assertTrue(wf2["next_action"]["ask_user"])

    def test_custom_workflow_approval_gate(self) -> None:
        started = self._call(
            "workflow_start",
            {
                "project_dir": str(self.root),
                "goal": "Release branch",
                "steps": [
                    {"id": "check", "title": "Run checks", "ask_user": False},
                    {"id": "push", "title": "Push branch", "ask_user": True, "recommended_tools": ["git_push"]},
                ],
            },
        )
        wf_id = started["workflow"]["workflow_id"]
        adv = self._call("workflow_advance", {"workflow_id": wf_id, "outcome": "done"})
        wf = adv["workflow"]
        self.assertTrue(wf["requires_user_decision"])
        self.assertEqual(wf["next_action"]["action"], "request_approval")
        self.assertTrue(wf["next_action"]["ask_user"])

    def test_apply_patch_and_compliance_emit_next_action(self) -> None:
        (self.root / ".mcp-policy.json").write_text(
            json.dumps({"banned_calls": [{"pattern": r"\beval\(", "message": "No eval", "severity": "error"}]}),
            encoding="utf-8",
        )
        target = self.root / "app.py"
        target.write_text("x = 1\ny = 1\n", encoding="utf-8")

        # 1. Ambiguous edit -> next_action directs read_file around candidate_lines
        amb = self._call(
            "apply_patch",
            {
                "project_dir": str(self.root),
                "file_path": "app.py",
                "edits": [{"old_text": "= 1", "new_text": "= 2"}],
            },
        )
        self.assertFalse(amb["ok"])
        self.assertEqual(amb["candidate_lines"], [1, 2])
        self.assertEqual(amb["next_action"]["tool"], "read_file")
        self.assertFalse(amb["next_action"]["ask_user"])

        # 2. Atomic Compliance Gate rollback -> next_action directs fix_and_retry
        bad = self._call(
            "apply_patch",
            {
                "project_dir": str(self.root),
                "file_path": "app.py",
                "edits": [{"old_text": "x = 1", "new_text": "x = eval('1')"}],
            },
        )
        self.assertFalse(bad["ok"])
        self.assertTrue(bad["rolled_back"])
        self.assertEqual(bad["next_action"]["action"], "fix_and_retry")
        self.assertFalse(bad["next_action"]["ask_user"])

        # 3. Clean edit -> next_action directs verify_changes
        good = self._call(
            "apply_patch",
            {
                "project_dir": str(self.root),
                "file_path": "app.py",
                "edits": [{"old_text": "x = 1", "new_text": "x = 42"}],
            },
        )
        self.assertTrue(good["ok"])
        self.assertEqual(good["next_action"]["action"], "verify_changes")
        self.assertFalse(good["next_action"]["ask_user"])

        # 4. check_compliance on clean file -> next_action directs git_inspect
        comp_ok = self._call(
            "check_compliance",
            {"project_dir": str(self.root), "files": ["app.py"]},
        )
        self.assertTrue(comp_ok["ok"])
        self.assertEqual(comp_ok["next_action"]["tool"], "git_inspect")

        # 5. check_compliance on violating file -> next_action directs apply_patch
        target.write_text("x = eval('1')\n", encoding="utf-8")
        comp_bad = self._call(
            "check_compliance",
            {"project_dir": str(self.root), "files": ["app.py"]},
        )
        self.assertFalse(comp_bad["ok"])
        self.assertEqual(comp_bad["next_action"]["action"], "fix_and_retry")
        self.assertEqual(comp_bad["next_action"]["tool"], "apply_patch")

    def test_job_start_emits_next_action_while_running(self) -> None:
        script = self.root / "slow_task.py"
        script.write_text("import time\ntime.sleep(0.5)\nprint('done')\n", encoding="utf-8")
        res = self._call(
            "job_start",
            {
                "project_dir": str(self.root),
                "binary": "python3",
                "args": ["slow_task.py"],
                "initial_wait_sec": 0,
            },
        )
        self.assertTrue(res["ok"])
        job_id = res["job_id"]
        if res["status"] == "running":
            self.assertEqual(res["next_action"]["tool"], "job_status")
            self.assertFalse(res["next_action"]["ask_user"])
        done = self._call("job_status", {"job_id": job_id, "wait_sec": 5})
        self.assertEqual(done["status"], "done")
        self.assertNotIn("next_action", done)

    def test_conversation_and_task_full_lifecycle(self) -> None:
        conv_res = self._call(
            "conversation_upsert",
            {
                "project_dir": str(self.root),
                "conversation_id": "conv_demo_1",
                "title": "Refactor auth flow",
                "summary": "Splitting token refresh logic",
                "metadata": {"branch": "feat/auth-refactor", "pr_number": 42},
            },
        )
        self.assertTrue(conv_res["ok"])
        self.assertTrue(conv_res["created"])
        self.assertEqual(conv_res["conversation"]["conversation_id"], "conv_demo_1")

        # Create two tasks
        t1 = self._call(
            "task_upsert",
            {
                "project_dir": str(self.root),
                "conversation_id": "conv_demo_1",
                "title": "Add refresh endpoint",
                "status": "in_progress",
                "priority": "high",
                "note": "Started editing router",
            },
        )
        self.assertTrue(t1["created"])
        tid1 = t1["task"]["task_id"]

        t2 = self._call(
            "task_upsert",
            {
                "project_dir": str(self.root),
                "conversation_id": "conv_demo_1",
                "title": "Write unit tests",
                "status": "pending",
                "priority": "normal",
            },
        )
        self.assertTrue(t2["created"])
        tid2 = t2["task"]["task_id"]

        # Update t1 status and append second note (history preserved)
        t1_upd = self._call(
            "task_upsert",
            {
                "project_dir": str(self.root),
                "conversation_id": "conv_demo_1",
                "task_id": tid1,
                "status": "done",
                "note": "Endpoint implemented and checked",
            },
        )
        self.assertFalse(t1_upd["created"])
        self.assertEqual(t1_upd["task"]["status"], "done")
        self.assertEqual(len(t1_upd["task"]["notes"]), 2)
        self.assertEqual(t1_upd["conversation_task_summary"]["progress"], "1/2")

        # Block t2 with reason, then inspect via conversation_get and resource
        self._call(
            "task_upsert",
            {
                "project_dir": str(self.root),
                "conversation_id": "conv_demo_1",
                "task_id": tid2,
                "status": "blocked",
                "blocked_reason": "Waiting on fixture key",
            },
        )

        # Link a workflow to the same conversation
        wf = self._call(
            "workflow_start",
            {
                "project_dir": str(self.root),
                "conversation_id": "conv_demo_1",
                "goal": "Verify auth refactor",
                "template": "review",
            },
        )
        self.assertEqual(wf["workflow"]["conversation_id"], "conv_demo_1")

        # conversation_get returns tasks + linked workflow + counts
        fetched = self._call("conversation_get", {"conversation_id": "conv_demo_1"})
        self.assertTrue(fetched["ok"])
        self.assertEqual(len(fetched["tasks"]), 2)
        self.assertEqual(len(fetched["workflows"]), 1)
        self.assertEqual(fetched["conversation"]["task_summary"]["by_status"]["blocked"], 1)
        self.assertEqual(fetched["conversation"]["task_summary"]["by_status"]["done"], 1)

        # task_list filtering
        blocked_tasks = self._call("task_list", {"conversation_id": "conv_demo_1", "status": "blocked"})
        self.assertEqual(blocked_tasks["count"], 1)
        self.assertEqual(blocked_tasks["tasks"][0]["task_id"], tid2)

        # workflow_status filtering by conversation_id
        wfs = self._call("workflow_status", {"conversation_id": "conv_demo_1"})
        self.assertEqual(wfs["count"], 1)

        # conversation_list search + active resource
        listed = self._call("conversation_list", {"project_dir": str(self.root), "query": "auth"})
        self.assertEqual(listed["count"], 1)
        res_active = self._read_resource("dev://conversations/active")
        self.assertEqual(res_active["count"], 1)
        self.assertEqual(res_active["conversations"][0]["conversation_id"], "conv_demo_1")

        # Marking conversation completed removes it from active resource
        self._call(
            "conversation_upsert",
            {"project_dir": str(self.root), "conversation_id": "conv_demo_1", "status": "completed"},
        )
        self.assertEqual(self._read_resource("dev://conversations/active")["count"], 0)

    def test_task_upsert_auto_creates_conversation_and_redacts_secrets(self) -> None:
        res = self._call(
            "task_upsert",
            {
                "project_dir": str(self.root),
                "conversation_id": "conv_auto_sec",
                "title": "Fix key ghp_1234567890abcdefghijklmnopqrstuvwx",
                "note": "Checked token sk-abcdefghijklmnopqrstuvwxyz1234",
            },
        )
        self.assertTrue(res["ok"])
        self.assertNotIn("ghp_1234567890", res["task"]["title"])
        self.assertNotIn("sk-abcdefghijklmnopqrstuvwxyz", res["task"]["notes"][0]["text"])
        conv = self._call("conversation_get", {"conversation_id": "conv_auto_sec"})
        self.assertTrue(conv["ok"])
        self.assertEqual(conv["conversation"]["status"], "active")

    def test_workflow_advance_reset_unblocks_circuit_breaker(self) -> None:
        started = self._call(
            "workflow_start",
            {"project_dir": str(self.root), "goal": "Unblock test", "template": "bugfix", "max_retries": 1},
        )
        wf_id = started["workflow"]["workflow_id"]
        tripped = self._call("workflow_advance", {"workflow_id": wf_id, "outcome": "failed", "error": "Boom"})
        self.assertEqual(tripped["workflow"]["status"], "blocked")

        reset = self._call(
            "workflow_advance",
            {"workflow_id": wf_id, "outcome": "reset", "note": "User fixed env"},
        )
        self.assertTrue(reset["ok"])
        self.assertEqual(reset["workflow"]["status"], "active")
        self.assertEqual(reset["workflow"]["current_step"]["attempts"], 0)
        self.assertEqual(reset["workflow"]["next_action"]["action"], "execute_step")

    def test_legacy_workflows_sqlite_migration_adds_conversation_id(self) -> None:
        import sqlite3

        wf_dir = self.state / "workflows"
        wf_dir.mkdir(parents=True, exist_ok=True)
        db = wf_dir / "workflows.sqlite"
        conn = sqlite3.connect(str(db))
        conn.execute(
            """
            CREATE TABLE workflows (
                workflow_id TEXT PRIMARY KEY,
                project_dir TEXT NOT NULL,
                goal TEXT NOT NULL,
                template TEXT NOT NULL,
                status TEXT NOT NULL,
                current_index INTEGER NOT NULL,
                max_retries INTEGER NOT NULL,
                steps_json TEXT NOT NULL,
                created_at REAL NOT NULL,
                updated_at REAL NOT NULL
            )
            """
        )
        conn.execute(
            "INSERT INTO workflows VALUES ('wf_legacy', ?, 'Old goal', 'review', 'active', 0, 3, '[]', 1.0, 1.0)",
            (str(self.root),),
        )
        conn.commit()
        conn.close()

        listed = self._call("workflow_status", {"project_dir": str(self.root)})
        self.assertTrue(listed["ok"])
        self.assertEqual(listed["count"], 1)
        self.assertEqual(listed["workflows"][0]["workflow_id"], "wf_legacy")
        self.assertEqual(listed["workflows"][0]["conversation_id"], "")

    def test_cross_conversation_and_cross_project_guards(self) -> None:
        other_proj = self.base / "other_proj"
        other_proj.mkdir(parents=True, exist_ok=True)
        cfg2 = ServerConfig(
            allowed_roots=[str(self.root), str(other_proj)],
            audit_log_path=self.state / "audit.jsonl",
            agent_mode="off",
        )
        server2 = MCPServer(cfg2, self.registry, stdout=self.out)
        try:
            def call2(name: str, arguments: dict) -> dict:
                self.out.seek(0)
                self.out.truncate(0)
                server2.handle_message(
                    {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": arguments}},
                    threaded=False,
                )
                return json.loads(self.out.getvalue().strip())["result"]

            created = call2(
                "task_upsert",
                {
                    "project_dir": str(self.root),
                    "conversation_id": "conv_a",
                    "title": "Task in A",
                },
            )["structuredContent"]
            tid = created["task"]["task_id"]

            # Wrong conversation_id must fail and MUST NOT create a ghost conversation 'conv_b'
            bad_conv = call2(
                "task_upsert",
                {
                    "project_dir": str(self.root),
                    "conversation_id": "conv_b",
                    "task_id": tid,
                    "status": "done",
                },
            )
            self.assertTrue(bad_conv.get("isError"))
            self.assertIn("conv_a", bad_conv["content"][0]["text"])
            ghost = call2("conversation_get", {"conversation_id": "conv_b"})["structuredContent"]
            self.assertFalse(ghost["ok"])

            # Wrong project_dir on conversation_upsert, task_upsert, and workflow_start must fail
            bad_proj_conv = call2(
                "conversation_upsert",
                {"project_dir": str(other_proj), "conversation_id": "conv_a", "title": "Hijack"},
            )
            self.assertTrue(bad_proj_conv.get("isError"))

            bad_proj_task = call2(
                "task_upsert",
                {"project_dir": str(other_proj), "conversation_id": "conv_a", "title": "Hijack task"},
            )
            self.assertTrue(bad_proj_task.get("isError"))

            bad_proj_wf = call2(
                "workflow_start",
                {"project_dir": str(other_proj), "conversation_id": "conv_a", "goal": "Hijack wf"},
            )
            self.assertTrue(bad_proj_wf.get("isError"))
        finally:
            server2.shutdown()

    def test_protocol_captures_client_info_and_meta_conversation_id(self) -> None:
        # Simulate MCP initialize with clientInfo
        self.out.seek(0)
        self.out.truncate(0)
        self.server.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 10,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-03-26",
                    "clientInfo": {"name": "gemini-app", "version": "1.0"},
                },
            },
            threaded=False,
        )

        def call_with_meta(name: str, arguments: dict, meta: dict) -> dict:
            self.out.seek(0)
            self.out.truncate(0)
            self.server.handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 11,
                    "method": "tools/call",
                    "params": {"name": name, "arguments": arguments, "_meta": meta},
                },
                threaded=False,
            )
            return json.loads(self.out.getvalue().strip())["result"]["structuredContent"]

        meta = {"conversationId": "c_host_meta_123"}
        conv = call_with_meta(
            "conversation_upsert",
            {"project_dir": str(self.root), "title": "Meta-bound session"},
            meta,
        )
        self.assertTrue(conv["ok"])
        self.assertEqual(conv["conversation"]["conversation_id"], "c_host_meta_123")
        self.assertEqual(conv["conversation"]["metadata"].get("client"), "gemini-app")

        task = call_with_meta(
            "task_upsert",
            {"project_dir": str(self.root), "title": "Implicit meta task"},
            meta,
        )
        self.assertTrue(task["ok"])
        self.assertEqual(task["task"]["conversation_id"], "c_host_meta_123")

        fetched = call_with_meta("conversation_get", {}, meta)
        self.assertTrue(fetched["ok"])
        self.assertEqual(len(fetched["tasks"]), 1)

    def test_conversation_auto_detects_and_filters_git_branch(self) -> None:
        import subprocess

        subprocess.run(["git", "init", "-b", "feat/task-ledger"], cwd=str(self.root), check=True, capture_output=True)
        res = self._call(
            "conversation_upsert",
            {"project_dir": str(self.root), "title": "Branch tracked session"},
        )
        self.assertTrue(res["ok"])
        self.assertEqual(res["conversation"]["git_branch"], "feat/task-ledger")

        matched = self._call("conversation_list", {"project_dir": str(self.root), "branch": "feat/task-ledger"})
        self.assertEqual(matched["count"], 1)
        missed = self._call("conversation_list", {"project_dir": str(self.root), "branch": "other-branch"})
        self.assertEqual(missed["count"], 0)


if __name__ == "__main__":
    unittest.main()
