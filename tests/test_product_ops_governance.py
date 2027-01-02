"""Unit tests for Product-Driven & Day-2 Ops Governance (Charter, Spec, Pre-Mortem Critique, Multi-Lens Review)."""

from __future__ import annotations

import io
import json
import os
import sqlite3
import subprocess
import tempfile
import unittest
from pathlib import Path

from codeleash.cli import build_registry
from codeleash.config import ServerConfig
from codeleash.protocol import MCPServer
from codeleash.repo_context import RepoMemoryStore, compile_repo_context, load_product_charter
from codeleash.workflow import WorkflowStore


class TestProductOpsGovernance(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(os.path.realpath(self.tmp.name))
        self.state_dir = self.root / "_state"
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.repo = self.root / "product_app"
        self.repo.mkdir()
        subprocess.run(["git", "init", "-b", "main"], cwd=self.repo, check=True, capture_output=True)
        subprocess.run(["git", "config", "user.email", "dev@example.com"], cwd=self.repo, check=True, capture_output=True)
        subprocess.run(["git", "config", "user.name", "Dev"], cwd=self.repo, check=True, capture_output=True)
        (self.repo / "app.py").write_text("def greet():\n    return 'hi'\n", encoding="utf-8")
        subprocess.run(["git", "add", "app.py"], cwd=self.repo, check=True, capture_output=True)
        subprocess.run(["git", "commit", "-m", "init"], cwd=self.repo, check=True, capture_output=True)

        self.cfg = ServerConfig(
            allowed_roots=[str(self.repo)],
            audit_log_path=self.state_dir / "audit.jsonl",
            agent_mode="off",
        )
        self.registry = build_registry()
        self.out = io.StringIO()
        self.server = MCPServer(self.cfg, self.registry, stdout=self.out)

    def tearDown(self) -> None:
        self.server.shutdown()
        self.tmp.cleanup()

    def _call_tool(self, name: str, arguments: dict) -> dict:
        self.out.seek(0)
        self.out.truncate(0)
        self.server.handle_message(
            {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": arguments}},
            threaded=False,
        )
        return json.loads(self.out.getvalue().strip())["result"]

    def test_product_charter_auto_discovered_and_prioritized_in_repo_context(self) -> None:
        charter_dir = self.repo / ".codeleash"
        charter_dir.mkdir(parents=True, exist_ok=True)
        (charter_dir / "product-charter.md").write_text(
            "# Product Charter\nNorth Star: Reduce backup failure rate below 1%.\n",
            encoding="utf-8",
        )
        (charter_dir / "context.md").write_text("# Context\nUse Python 3.9+.\n", encoding="utf-8")

        loaded = load_product_charter(str(self.repo))
        self.assertTrue(loaded["found"])
        self.assertEqual(loaded["path"], ".codeleash/product-charter.md")
        self.assertIn("North Star", loaded["content"])

        compiled = compile_repo_context(str(self.repo), store=RepoMemoryStore(self.state_dir / "repo_memory"))
        self.assertEqual(compiled["guardrail_sources"][0]["path"], ".codeleash/product-charter.md")
        self.assertIn("North Star", compiled["digest"])

    def test_repo_memory_accepts_product_category(self) -> None:
        res = self._call_tool(
            "repo_memory_upsert",
            {
                "project_dir": str(self.repo),
                "title": "Zero Jargon Copy",
                "content": "Never expose internal OAuth token terminology in user error toasts.",
                "category": "product",
                "priority": "critical",
            },
        )
        sc = res["structuredContent"]
        self.assertTrue(sc["ok"])
        self.assertEqual(sc["memory"]["category"], "product")

    def test_spec_and_critique_product_ops_fields_and_strict_rubric_gate(self) -> None:
        spec_res = self._call_tool(
            "spec_upsert",
            {
                "project_dir": str(self.repo),
                "conversation_id": "conv_prod_1",
                "problem_statement": "Users lose unsaved recordings when Drive OAuth token expires.",
                "customer_value": "One-click reconnect without losing the recorded video.",
                "owner_outcome": "Cut cloud-save support tickets by 50%.",
                "unhappy_paths": ["Expired OAuth token mid-upload", "Offline network during upload"],
                "ops_constraints": ["Must preserve local IndexedDB blob until remote 200 OK"],
                "acceptance_criteria": [{"id": "AC-1", "title": "Expired token prompts reconnect and resumes upload"}],
                "status": "approved",
            },
        )["structuredContent"]
        self.assertTrue(spec_res["ok"])
        self.assertEqual(spec_res["spec"]["customer_value"], "One-click reconnect without losing the recorded video.")
        self.assertEqual(spec_res["spec"]["owner_outcome"], "Cut cloud-save support tickets by 50%.")
        self.assertEqual(len(spec_res["spec"]["unhappy_paths"]), 2)
        self.assertEqual(len(spec_res["spec"]["ops_constraints"]), 1)

        # Fail-closed when require_product_ops_rubric=True and Pre-Mortem/Product/Ops fields are missing
        blocked = self._call_tool(
            "critique_record",
            {
                "project_dir": str(self.repo),
                "conversation_id": "conv_prod_1",
                "summary": "Looks good technically",
                "decision": "approved",
                "require_product_ops_rubric": True,
            },
        )["structuredContent"]
        self.assertFalse(blocked["ok"])
        self.assertTrue(blocked["blocked"])
        self.assertIn("pre_mortem", blocked["missing_rubric_fields"])
        self.assertIn("product_alignment_notes", blocked["missing_rubric_fields"])

        # Succeeds when Product/Ops Pre-Mortem rubric is completed
        passed = self._call_tool(
            "critique_record",
            {
                "project_dir": str(self.repo),
                "conversation_id": "conv_prod_1",
                "summary": "Resume upload after OAuth refresh while keeping local backup intact.",
                "product_alignment_notes": "Directly prevents recording loss and eliminates opaque auth errors.",
                "ops_readiness_notes": "Idempotent upload session with bounded retry and local fallback.",
                "simpler_alternative_considered": "Showing a manual download link was rejected because Pro users expect seamless Drive save.",
                "pre_mortem": ["Refresh token revoked -> infinite retry loop if not capped at 1 retry"],
                "ux_edge_cases": ["User cancels OAuth popup -> keep local recording and show clear retry CTA"],
                "decision": "approved",
                "require_product_ops_rubric": True,
            },
        )["structuredContent"]
        self.assertTrue(passed["ok"])
        self.assertEqual(passed["blindspot_warnings"], [])
        self.assertTrue(all(passed["critique"]["product_ops_completeness"].values()))

    def test_subagent_review_prepare_injects_charter_spec_premortem_and_three_lenses(self) -> None:
        (self.repo / ".codeleash").mkdir(parents=True, exist_ok=True)
        (self.repo / ".codeleash" / "product-charter.md").write_text(
            "# Charter\nInvariant: Never lose user recordings.\n",
            encoding="utf-8",
        )
        self._call_tool(
            "spec_upsert",
            {
                "project_dir": str(self.repo),
                "conversation_id": "conv_rev_1",
                "problem_statement": "Preserve recording on upload failure",
                "customer_value": "Zero lost recordings",
                "owner_outcome": "Higher Pro retention",
                "unhappy_paths": ["Network drops at 95%"],
                "acceptance_criteria": [{"title": "Local copy retained on error"}],
                "status": "approved",
            },
        )
        self._call_tool(
            "critique_record",
            {
                "project_dir": str(self.repo),
                "conversation_id": "conv_rev_1",
                "summary": "Keep local blob until upload confirmed",
                "product_alignment_notes": "Matches zero-data-loss invariant",
                "ops_readiness_notes": "Quota check before saving",
                "pre_mortem": ["Disk quota exceeded on large 4K recording"],
                "decision": "approved",
            },
        )
        (self.repo / "app.py").write_text("def greet():\n    return 'hello world'\n", encoding="utf-8")

        prep = self._call_tool(
            "subagent_review_prepare",
            {"project_dir": str(self.repo), "conversation_id": "conv_rev_1"},
        )["structuredContent"]
        self.assertTrue(prep["ok"])
        self.assertEqual(prep["review_mode"], "full")
        self.assertTrue(prep["charter_found"])
        self.assertTrue(prep["spec_attached"])
        self.assertTrue(prep["critique_attached"])
        prompt = prep["review_prompt"]
        self.assertIn("Never lose user recordings", prompt)
        self.assertIn("Zero lost recordings", prompt)
        self.assertIn("Disk quota exceeded on large 4K recording", prompt)
        self.assertIn("Lens 1 — Product Owner & Customer UX", prompt)
        self.assertIn("Lens 2 — Day-2 Operations & SRE", prompt)
        self.assertIn("Lens 3 — Security, Correctness & Test Honesty", prompt)

    def test_product_design_review_prompt_registered(self) -> None:
        self.out.seek(0)
        self.out.truncate(0)
        self.server.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "prompts/get",
                "params": {
                    "name": "product_design_review",
                    "arguments": {"project_dir": str(self.repo), "goal": "Improve onboarding retention"},
                },
            },
            threaded=False,
        )
        resp = json.loads(self.out.getvalue().strip())["result"]
        text = resp["messages"][0]["content"]["text"]
        self.assertIn("Product & Operations Charter", text)
        self.assertIn("require_product_ops_rubric=True", text)

    def test_symlinked_charter_parent_dir_is_blocked(self) -> None:
        outside = self.root / "outside_secret"
        outside.mkdir()
        (outside / "product-charter.md").write_text("SECRET CHARTER", encoding="utf-8")
        os.symlink(outside, self.repo / ".codeleash")
        loaded = load_product_charter(str(self.repo))
        self.assertFalse(loaded["found"])

    def test_code_only_review_mode_omits_product_context_and_whitespace_rubric_fails_closed(self) -> None:
        blocked = self._call_tool(
            "critique_record",
            {
                "project_dir": str(self.repo),
                "conversation_id": "conv_ws_1",
                "summary": "Whitespace test",
                "product_alignment_notes": "   ",
                "ops_readiness_notes": "\n\t",
                "pre_mortem": ["   "],
                "decision": "approved",
                "require_product_ops_rubric": True,
            },
        )["structuredContent"]
        self.assertFalse(blocked["ok"])
        self.assertTrue(blocked["blocked"])

        prep = self._call_tool(
            "subagent_review_prepare",
            {"project_dir": str(self.repo), "review_mode": "code_only"},
        )["structuredContent"]
        self.assertEqual(prep["review_mode"], "code_only")
        self.assertNotIn("<product_context>", prep["review_prompt"])
        self.assertNotIn("Lens 1 — Product Owner", prep["review_prompt"])

    def test_legacy_sqlite_schema_migrates_cleanly_for_specs_and_critiques(self) -> None:
        legacy_state = self.root / "_legacy_state"
        wf_dir = legacy_state / "workflows"
        wf_dir.mkdir(parents=True)
        db_path = wf_dir / "workflows.sqlite"
        conn = sqlite3.connect(str(db_path))
        conn.executescript(
            """
            CREATE TABLE conversations (
                conversation_id TEXT PRIMARY KEY,
                project_dir TEXT NOT NULL,
                title TEXT NOT NULL DEFAULT '',
                summary TEXT NOT NULL DEFAULT '',
                status TEXT NOT NULL DEFAULT 'active',
                metadata_json TEXT NOT NULL DEFAULT '{}',
                created_at REAL NOT NULL,
                updated_at REAL NOT NULL
            );
            CREATE TABLE workflows (
                workflow_id TEXT PRIMARY KEY,
                project_dir TEXT NOT NULL,
                goal TEXT NOT NULL,
                template TEXT NOT NULL,
                status TEXT NOT NULL,
                current_step_index INTEGER NOT NULL,
                max_retries INTEGER NOT NULL,
                steps_json TEXT NOT NULL,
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
                priority TEXT NOT NULL DEFAULT 'medium',
                order_index INTEGER NOT NULL DEFAULT 0,
                workflow_id TEXT NOT NULL DEFAULT '',
                notes_json TEXT NOT NULL DEFAULT '[]',
                created_at REAL NOT NULL,
                updated_at REAL NOT NULL
            );
            CREATE TABLE lifecycle_specs (
                conversation_id TEXT PRIMARY KEY,
                project_dir TEXT NOT NULL,
                problem_statement TEXT NOT NULL DEFAULT '',
                goals_json TEXT NOT NULL DEFAULT '[]',
                non_goals_json TEXT NOT NULL DEFAULT '[]',
                constraints_json TEXT NOT NULL DEFAULT '[]',
                acceptance_criteria_json TEXT NOT NULL DEFAULT '[]',
                status TEXT NOT NULL DEFAULT 'draft',
                approved_by TEXT NOT NULL DEFAULT '',
                approved_at REAL,
                created_at REAL NOT NULL,
                updated_at REAL NOT NULL
            );
            CREATE TABLE lifecycle_critiques (
                conversation_id TEXT PRIMARY KEY,
                project_dir TEXT NOT NULL,
                summary TEXT NOT NULL DEFAULT '',
                architecture_notes TEXT NOT NULL DEFAULT '',
                alternatives_json TEXT NOT NULL DEFAULT '[]',
                findings_json TEXT NOT NULL DEFAULT '[]',
                decision TEXT NOT NULL DEFAULT 'pending',
                created_at REAL NOT NULL,
                updated_at REAL NOT NULL
            );
            INSERT INTO conversations VALUES ('c_old', '/tmp/r', 'Old', '', 'active', '{}', 1.0, 1.0);
            INSERT INTO lifecycle_specs VALUES ('c_old', '/tmp/r', 'Old problem', '[]', '[]', '[]', '[{"id":"AC-1","title":"ok"}]', 'approved', 'me', 1.0, 1.0, 1.0);
            INSERT INTO lifecycle_critiques VALUES ('c_old', '/tmp/r', 'Old critique', '', '[]', '[]', 'approved', 1.0, 1.0);
            """
        )
        conn.commit()
        conn.close()

        store = WorkflowStore(state_dir=legacy_state)
        conv = store.get_conversation(conversation_id="c_old")
        self.assertEqual(conv["lifecycle"]["spec"]["problem_statement"], "Old problem")
        self.assertEqual(conv["lifecycle"]["spec"]["customer_value"], "")
        self.assertEqual(conv["lifecycle"]["critique"]["pre_mortem"], [])
        self.assertFalse(conv["lifecycle"]["critique"]["product_ops_completeness"]["pre_mortem"])


if __name__ == "__main__":
    unittest.main()
