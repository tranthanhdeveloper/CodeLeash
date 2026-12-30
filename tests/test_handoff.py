"""Unit tests for Multi-Tool Planner -> Executor Handoff (leases, conflict locks, brief export, cross-client attach)."""

from __future__ import annotations

import io
import json
import os
import sqlite3
import tempfile
import time
import unittest
from pathlib import Path

from codeleash.cli import build_registry
from codeleash.config import RootGuard, ServerConfig
from codeleash.handoff import _safe_handoff_filename, write_handoff_file
from codeleash.protocol import MCPServer
from codeleash.workflow import WorkflowStore


class TestMultiToolHandoff(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(os.path.realpath(self.tmp.name))
        self.root = self.base / "proj"
        self.root.mkdir(parents=True, exist_ok=True)
        (self.root / "src").mkdir(parents=True, exist_ok=True)
        (self.root / "src" / "auth.py").write_text("def login():\n    return True\n", encoding="utf-8")
        (self.root / "src" / "billing.py").write_text("def charge():\n    return 1\n", encoding="utf-8")
        (self.root / ".mcp-policy.json").write_text(
            json.dumps(
                {
                    "scoped_rules": [
                        {"glob": "src/auth.py", "rules": ["Never log plaintext tokens."]},
                    ]
                }
            ),
            encoding="utf-8",
        )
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

    def _call(self, name: str, arguments: dict, *, server: MCPServer | None = None, out: io.StringIO | None = None) -> dict:
        srv = server or self.server
        buf = out or self.out
        buf.seek(0)
        buf.truncate(0)
        srv.handle_message(
            {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": arguments}},
            threaded=False,
        )
        raw = json.loads(buf.getvalue().strip())
        return raw["result"]["structuredContent"]

    def _seed_plan(self) -> tuple[str, str, str]:
        conv = self._call(
            "conversation_upsert",
            {
                "project_dir": str(self.root),
                "title": "Auth & Billing Refactor",
                "summary": "Split auth token helper and billing service",
                "metadata": {"client": "antigravity-planner", "mcp_pid": 999999},
            },
        )
        cid = conv["conversation"]["conversation_id"]
        self._call(
            "spec_upsert",
            {
                "project_dir": str(self.root),
                "conversation_id": cid,
                "problem_statement": "Decouple auth and billing",
                "goals": ["Clean token validation"],
                "non_goals": ["UI changes"],
                "constraints": ["Zero external deps"],
                "acceptance_criteria": [
                    {"id": "AC-1", "title": "Auth unit tests pass", "verification": "unittest"},
                ],
                "status": "approved",
            },
        )
        cr = self._call(
            "critique_record",
            {
                "project_dir": str(self.root),
                "conversation_id": cid,
                "summary": "Keep modules isolated",
                "architecture_notes": "No circular imports between auth and billing",
                "findings": [
                    {
                        "severity": "major",
                        "status": "mitigated",
                        "description": "Shared secret handling",
                        "mitigation": "Use redact_secrets",
                    }
                ],
                "decision": "approved",
            },
        )
        self.assertTrue(cr["ok"])
        t1 = self._call(
            "task_upsert",
            {
                "project_dir": str(self.root),
                "conversation_id": cid,
                "task_id": "t_auth",
                "title": "Refactor auth module",
                "target_files": ["src/auth.py"],
                "assigned_to": "codex-cli",
                "handoff_notes": "Preserve public login() signature",
            },
        )
        t2 = self._call(
            "task_upsert",
            {
                "project_dir": str(self.root),
                "conversation_id": cid,
                "task_id": "t_billing",
                "title": "Update billing integration",
                "depends_on": ["t_auth"],
                "target_files": ["src/billing.py"],
            },
        )
        self.assertTrue(t1["ok"])
        self.assertTrue(t2["ok"])
        return cid, "t_auth", "t_billing"

    def test_claim_lease_conflict_and_handoff_submit_loop(self) -> None:
        cid, t1, _ = self._seed_plan()

        # Executor A claims t_auth
        claimed = self._call(
            "task_claim",
            {
                "project_dir": str(self.root),
                "conversation_id": cid,
                "task_id": t1,
                "executor": "cursor-sonnet",
                "lease_sec": 600,
            },
        )
        self.assertTrue(claimed["ok"])
        self.assertEqual(claimed["task"]["status"], "in_progress")
        self.assertEqual(claimed["task"]["claimed_by"], "cursor-sonnet")
        self.assertTrue(claimed["task"]["lease_active"])

        # Executor B is blocked while lease is active
        conflict = self._call(
            "task_claim",
            {
                "project_dir": str(self.root),
                "conversation_id": cid,
                "task_id": t1,
                "executor": "claude-code",
            },
        )
        self.assertFalse(conflict["ok"])
        self.assertTrue(conflict.get("claim_conflict"))
        self.assertEqual(conflict.get("claimed_by"), "cursor-sonnet")

        # Executor B cannot submit someone else's active lease without force
        bad_submit = self._call(
            "task_handoff_submit",
            {
                "project_dir": str(self.root),
                "conversation_id": cid,
                "task_id": t1,
                "executor": "claude-code",
                "next_status": "in_review",
            },
        )
        self.assertFalse(bad_submit["ok"])
        self.assertTrue(bad_submit.get("claim_conflict"))

        # Anonymous/empty executor also cannot submit someone else's active lease without force
        anon_submit = self._call(
            "task_handoff_submit",
            {
                "project_dir": str(self.root),
                "conversation_id": cid,
                "task_id": t1,
                "next_status": "in_review",
            },
        )
        self.assertFalse(anon_submit["ok"])
        self.assertTrue(anon_submit.get("claim_conflict"))

        # Executor A submits for Planner review -> lease released, status=in_review
        submitted = self._call(
            "task_handoff_submit",
            {
                "project_dir": str(self.root),
                "conversation_id": cid,
                "task_id": t1,
                "executor": "cursor-sonnet",
                "next_status": "in_review",
                "note": "Refactored login() and added tests",
                "handoff_notes": "All 5 unit tests pass; ready for Planner sign-off",
            },
        )
        self.assertTrue(submitted["ok"])
        self.assertEqual(submitted["task"]["status"], "in_review")
        self.assertEqual(submitted["task"]["claimed_by"], "")
        self.assertFalse(submitted["task"]["lease_active"])
        self.assertIn("Planner sign-off", submitted["task"]["handoff_notes"])

        # Another executor cannot claim a task while it is waiting in_review without force=True
        reclaim_review = self._call(
            "task_claim",
            {
                "project_dir": str(self.root),
                "conversation_id": cid,
                "task_id": t1,
                "executor": "claude-code",
            },
        )
        self.assertFalse(reclaim_review["ok"])
        self.assertIn("in_review", reclaim_review["error"])

    def test_claim_blocks_unsatisfied_dependencies_and_overlapping_target_files(self) -> None:
        cid, t1, t2 = self._seed_plan()

        # t_billing depends on t_auth -> blocked until t_auth is done
        dep_block = self._call(
            "task_claim",
            {
                "project_dir": str(self.root),
                "conversation_id": cid,
                "task_id": t2,
                "executor": "exec-2",
            },
        )
        self.assertFalse(dep_block["ok"])
        self.assertEqual(dep_block.get("unsatisfied_dependencies"), [t1])

        # Add t_auth_docs overlapping ./src/auth.py via parent dir & .. normalization
        self._call(
            "task_upsert",
            {
                "project_dir": str(self.root),
                "conversation_id": cid,
                "task_id": "t_auth_docs",
                "title": "Add docstrings to auth.py",
                "target_files": ["src/../src/auth.py"],
            },
        )
        self._call(
            "task_upsert",
            {
                "project_dir": str(self.root),
                "conversation_id": cid,
                "task_id": "t_src_dir",
                "title": "Refactor whole src directory",
                "target_files": ["src/"],
            },
        )

        # exec-1 claims t_auth
        c1 = self._call(
            "task_claim",
            {"project_dir": str(self.root), "conversation_id": cid, "task_id": t1, "executor": "exec-1"},
        )
        self.assertTrue(c1["ok"])

        # exec-2 cannot claim t_auth_docs (.. normalized) or t_src_dir (parent directory overlap)
        overlap = self._call(
            "task_claim",
            {"project_dir": str(self.root), "conversation_id": cid, "task_id": "t_auth_docs", "executor": "exec-2"},
        )
        self.assertFalse(overlap["ok"])
        self.assertEqual(len(overlap.get("file_conflicts", [])), 1)
        self.assertEqual(overlap["file_conflicts"][0]["overlapping_files"], ["src/auth.py"])

        dir_overlap = self._call(
            "task_claim",
            {"project_dir": str(self.root), "conversation_id": cid, "task_id": "t_src_dir", "executor": "exec-2"},
        )
        self.assertFalse(dir_overlap["ok"])
        self.assertEqual(dir_overlap["file_conflicts"][0]["overlapping_files"], ["src/auth.py"])

        # Same executor (exec-1) IS allowed to claim overlapping task
        same_exec = self._call(
            "task_claim",
            {"project_dir": str(self.root), "conversation_id": cid, "task_id": "t_auth_docs", "executor": "exec-1"},
        )
        self.assertTrue(same_exec["ok"])

        # Release t_auth as blocked sets blocked_reason
        blocked = self._call(
            "task_handoff_submit",
            {
                "project_dir": str(self.root),
                "conversation_id": cid,
                "task_id": t1,
                "executor": "exec-1",
                "next_status": "blocked",
                "note": "Waiting for OAuth secret format",
            },
        )
        self.assertTrue(blocked["ok"])
        self.assertEqual(blocked["task"]["status"], "blocked")
        self.assertEqual(blocked["task"]["blocked_reason"], "Waiting for OAuth secret format")

        # Mark t_auth done -> t_billing becomes claimable
        self._call(
            "task_upsert",
            {"project_dir": str(self.root), "conversation_id": cid, "task_id": t1, "status": "done"},
        )
        c2 = self._call(
            "task_claim",
            {"project_dir": str(self.root), "conversation_id": cid, "task_id": t2, "executor": "exec-2"},
        )
        self.assertTrue(c2["ok"])

    def test_plan_handoff_export_and_safe_file_write(self) -> None:
        cid, t1, _ = self._seed_plan()

        # Record a bug lesson anchored on src/auth.py so brief includes it
        rec = self._call(
            "record_bug_lesson",
            {
                "project_dir": str(self.root),
                "title": "Avoid timing leaks in token compare",
                "symptom": "Used == on HMAC digest",
                "root_cause": "String equality short-circuits on first mismatch",
                "instead_do": "Use hmac.compare_digest",
                "file_anchors": ["src/auth.py"],
            },
        )
        self.assertTrue(rec["ok"])

        exported = self._call(
            "plan_handoff_export",
            {
                "project_dir": str(self.root),
                "conversation_id": cid,
                "task_id": t1,
                "write_file": True,
                "filename": "../../unsafe/path/auth brief",
            },
        )
        self.assertTrue(exported["ok"])
        self.assertEqual(exported["selected_task_ids"], [t1])
        self.assertIn("src/auth.py", exported["scoped_policy_rules"])
        self.assertEqual(len(exported["relevant_lessons"]), 1)
        self.assertIn("Requirements Spec & Acceptance Criteria", exported["markdown"])
        self.assertIn("Architecture & Technical Critique", exported["markdown"])
        self.assertIn("Active Scoped Policy Rules", exported["markdown"])
        self.assertIn("Known Bug Lessons", exported["markdown"])
        self.assertIn(f"task_id='{t1}'", exported["markdown"])

        rel = exported["written_file"]
        self.assertIsNotNone(rel)
        self.assertTrue(rel.startswith(".agent/handoff/"))
        self.assertNotIn("..", rel)
        written_path = self.root / rel
        self.assertTrue(written_path.is_file())
        self.assertEqual(written_path.read_text(encoding="utf-8"), exported["markdown"])

        # Symlink target must be rejected
        guard = RootGuard(self.cfg)
        handoff_dir = self.root / ".agent" / "handoff"
        outside = self.base / "escape.md"
        outside.write_text("original", encoding="utf-8")
        symlink_path = handoff_dir / "sym.md"
        os.symlink(str(outside), str(symlink_path))
        with self.assertRaises(PermissionError):
            write_handoff_file(str(self.root), guard, "sym.md", "# test")
        self.assertEqual(outside.read_text(encoding="utf-8"), "original")
        self.assertEqual(_safe_handoff_filename("", "fallback-id"), "fallback-id.md")
        long_slug = _safe_handoff_filename("a" * 150, "fallback")
        self.assertTrue(long_slug.endswith(".md"))
        self.assertLessEqual(len(long_slug), 120)

    def test_cross_client_plan_attachment(self) -> None:
        cid, t1, _ = self._seed_plan()

        # Simulate a second MCP client (different server instance & client_name) without knowing conversation_id
        out2 = io.StringIO()
        server2 = MCPServer(self.cfg, self.registry, stdout=out2)
        try:
            server2.client_name = "cursor-executor"
            fetched = self._call(
                "conversation_get",
                {"project_dir": str(self.root), "cross_client": True},
                server=server2,
                out=out2,
            )
            self.assertTrue(fetched["ok"])
            self.assertEqual(fetched["conversation"]["conversation_id"], cid)

            listed = self._call(
                "task_list",
                {"project_dir": str(self.root), "cross_client": True},
                server=server2,
                out=out2,
            )
            self.assertTrue(listed["ok"])
            self.assertEqual(listed["count"], 2)

            claimed = self._call(
                "task_claim",
                {"project_dir": str(self.root), "task_id": t1, "executor": "cursor-executor", "cross_client": True},
                server=server2,
                out=out2,
            )
            self.assertTrue(claimed["ok"])
            self.assertEqual(claimed["task"]["claimed_by"], "cursor-executor")

            brief = self._call(
                "plan_handoff_export",
                {"project_dir": str(self.root), "cross_client": True},
                server=server2,
                out=out2,
            )
            self.assertTrue(brief["ok"])
            self.assertEqual(brief["conversation_id"], cid)
        finally:
            server2.shutdown()

    def test_legacy_sqlite_migration_and_expired_lease_takeover(self) -> None:
        legacy_state = self.base / "legacy_state"
        wf_dir = legacy_state / "workflows"
        wf_dir.mkdir(parents=True, exist_ok=True)
        db_path = wf_dir / "workflows.sqlite"
        conn = sqlite3.connect(str(db_path))
        conn.executescript(
            """
            CREATE TABLE conversations (
                conversation_id TEXT PRIMARY KEY,
                project_dir TEXT NOT NULL,
                title TEXT NOT NULL,
                summary TEXT NOT NULL DEFAULT '',
                status TEXT NOT NULL DEFAULT 'active',
                git_branch TEXT NOT NULL DEFAULT '',
                metadata_json TEXT NOT NULL DEFAULT '{}',
                created_at REAL NOT NULL,
                updated_at REAL NOT NULL
            );
            CREATE TABLE conversation_tasks (
                task_id TEXT PRIMARY KEY,
                conversation_id TEXT NOT NULL,
                project_dir TEXT NOT NULL,
                title TEXT NOT NULL,
                description TEXT NOT NULL DEFAULT '',
                status TEXT NOT NULL DEFAULT 'pending',
                priority TEXT NOT NULL DEFAULT 'normal',
                order_index INTEGER NOT NULL DEFAULT 0,
                depends_on_json TEXT NOT NULL DEFAULT '[]',
                blocked_reason TEXT NOT NULL DEFAULT '',
                workflow_id TEXT,
                notes_json TEXT NOT NULL DEFAULT '[]',
                created_at REAL NOT NULL,
                updated_at REAL NOT NULL
            );
            """
        )
        now = time.time()
        conn.execute(
            "INSERT INTO conversations VALUES (?, ?, ?, '', 'active', '', '{}', ?, ?)",
            ("conv_legacy", str(self.root), "Legacy Plan", now, now),
        )
        conn.execute(
            "INSERT INTO conversation_tasks VALUES (?, ?, ?, ?, '', 'pending', 'normal', 0, '[]', '', NULL, '[]', ?, ?)",
            ("task_legacy", "conv_legacy", str(self.root), "Old Task", now, now),
        )
        conn.commit()
        conn.close()

        store = WorkflowStore(state_dir=legacy_state)
        # Claim works on migrated legacy row
        res = store.claim_task(
            project_dir=str(self.root),
            conversation_id="conv_legacy",
            task_id="task_legacy",
            executor="exec-old",
            lease_sec=60,
        )
        self.assertTrue(res["ok"])
        self.assertEqual(res["task"]["claimed_by"], "exec-old")

        # Force lease expiration in DB and verify another executor can take over without force=True
        conn = sqlite3.connect(str(db_path))
        conn.execute("UPDATE conversation_tasks SET lease_expires_at = ? WHERE task_id = ?", (time.time() - 10, "task_legacy"))
        conn.commit()
        conn.close()

        takeover = store.claim_task(
            project_dir=str(self.root),
            conversation_id="conv_legacy",
            task_id="task_legacy",
            executor="exec-new",
            lease_sec=120,
        )
        self.assertTrue(takeover["ok"])
        self.assertEqual(takeover["task"]["claimed_by"], "exec-new")

    def test_cross_client_does_not_silently_attach_across_different_branches(self) -> None:
        store = WorkflowStore(state_dir=self.state)
        created = store.upsert_conversation(
            project_dir=str(self.root),
            title="Feature Auth Plan",
            git_branch="feat/auth",
            metadata={"client": "planner", "mcp_pid": 888888},
        )
        cid = created["conversation"]["conversation_id"]
        # Same branch attaches cleanly
        self.assertEqual(
            store.find_reusable_conversation(
                project_dir=str(self.root), git_branch="feat/auth", client_name="cursor", mcp_pid=12345, cross_client=True
            ),
            cid,
        )
        # Different branch does NOT silently attach to feat/auth plan
        self.assertEqual(
            store.find_reusable_conversation(
                project_dir=str(self.root), git_branch="feat/billing", client_name="cursor", mcp_pid=12345, cross_client=True
            ),
            "",
        )

    def test_handoff_performance_benchmark(self) -> None:
        cid, _, _ = self._seed_plan()
        # Seed a realistic 20-task DAG with target_files
        for i in range(18):
            self._call(
                "task_upsert",
                {
                    "project_dir": str(self.root),
                    "conversation_id": cid,
                    "task_id": f"t_bench_{i}",
                    "title": f"Benchmark task {i}",
                    "target_files": [f"src/mod_{i}.py"],
                    "assigned_to": "cursor",
                },
            )

        def _measure(fn, iters: int = 20) -> dict[str, float]:
            samples: list[float] = []
            for _ in range(iters):
                t0 = time.perf_counter()
                fn()
                samples.append((time.perf_counter() - t0) * 1000.0)
            samples.sort()
            p50 = samples[len(samples) // 2]
            p95 = samples[min(len(samples) - 1, int(len(samples) * 0.95))]
            return {"p50_ms": round(p50, 2), "p95_ms": round(p95, 2), "max_ms": round(samples[-1], 2)}

        def _claim_and_submit() -> None:
            r1 = self._call(
                "task_claim",
                {"project_dir": str(self.root), "conversation_id": cid, "task_id": "t_bench_0", "executor": "bench-exec"},
            )
            self.assertTrue(r1["ok"])
            r2 = self._call(
                "task_handoff_submit",
                {
                    "project_dir": str(self.root),
                    "conversation_id": cid,
                    "task_id": "t_bench_0",
                    "executor": "bench-exec",
                    "next_status": "pending",
                    "handoff_notes": "bench cycle",
                },
            )
            self.assertTrue(r2["ok"])

        metrics = {
            "conversation_get_cross_client": _measure(
                lambda: self._call("conversation_get", {"project_dir": str(self.root), "cross_client": True})
            ),
            "task_list_cross_client": _measure(
                lambda: self._call("task_list", {"project_dir": str(self.root), "cross_client": True})
            ),
            "task_claim_plus_submit_roundtrip": _measure(_claim_and_submit),
            "plan_handoff_export_memory": _measure(
                lambda: self._call("plan_handoff_export", {"project_dir": str(self.root), "conversation_id": cid})
            ),
            "plan_handoff_export_write_file": _measure(
                lambda: self._call(
                    "plan_handoff_export",
                    {"project_dir": str(self.root), "conversation_id": cid, "write_file": True, "filename": "bench"},
                )
            ),
        }
        print(f"\n[BENCHMARK] {json.dumps(metrics)}")
        # Guard against performance regressions
        self.assertLess(metrics["conversation_get_cross_client"]["p95_ms"], 80.0)
        self.assertLess(metrics["task_list_cross_client"]["p95_ms"], 80.0)
        self.assertLess(metrics["task_claim_plus_submit_roundtrip"]["p95_ms"], 120.0)
        self.assertLess(metrics["plan_handoff_export_memory"]["p95_ms"], 150.0)
        self.assertLess(metrics["plan_handoff_export_write_file"]["p95_ms"], 200.0)


if __name__ == "__main__":
    unittest.main()
