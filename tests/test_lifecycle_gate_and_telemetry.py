"""Tests for Smart Tiered Lifecycle Gate, Bug Escape / Rework Telemetry, and Tuning Engine."""

from __future__ import annotations

import json
import subprocess
import tempfile
import unittest
from pathlib import Path

from codeleash.config import RootGuard, ServerConfig, load_config
from codeleash.dashboard import DASHBOARD_HTML, build_dashboard_snapshot
from codeleash.registry import Registry, ToolContext
from codeleash.runner import CommandRunner
from codeleash.services import ServiceManager
from codeleash.telemetry import (
    compute_gate_telemetry_summary,
    evaluate_gate_decision,
    record_commit_event,
    record_job_outcome,
    record_patch_event,
)
from codeleash.tools import editor as editor_tools
from codeleash.tools import workflow as workflow_tools
from codeleash.workflow import WorkflowStore


class TestLifecycleGateAndTelemetry(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name).resolve()
        self.repo = self.root / "repo"
        self.repo.mkdir()
        self.state_dir = self.root / "state"
        self.state_dir.mkdir()

        subprocess.run(["git", "init", "-b", "feature/gate-test"], cwd=self.repo, check=True, capture_output=True)
        subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=self.repo, check=True, capture_output=True)
        subprocess.run(["git", "config", "user.name", "Test User"], cwd=self.repo, check=True, capture_output=True)
        (self.repo / "a.py").write_text("def add(x, y):\n    return x + y\n", encoding="utf-8")
        (self.repo / "b.py").write_text("def mul(x, y):\n    return x * y\n", encoding="utf-8")
        subprocess.run(["git", "add", "."], cwd=self.repo, check=True, capture_output=True)
        subprocess.run(["git", "commit", "-m", "init"], cwd=self.repo, check=True, capture_output=True)

        self.cfg = ServerConfig(
            allowed_roots=[str(self.repo)],
            audit_log_path=self.state_dir / "audit.jsonl",
            agent_mode="off",
            lifecycle_gate="tiered",
        )
        self.registry = Registry()
        editor_tools.register(self.registry)
        workflow_tools.register(self.registry)
        self.runner = CommandRunner(self.cfg)
        self.guard = RootGuard(self.cfg)
        self.services = ServiceManager(self.cfg)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _call(self, tool_name: str, args: dict, *, client_meta: dict | None = None) -> dict:
        ctx = ToolContext(
            config=self.cfg,
            guard=self.guard,
            runner=self.runner,
            services=self.services,
            req_id="test",
            meta=client_meta or {},
        )
        spec = self.registry.get_tool(tool_name)
        assert spec is not None, f"Unknown tool: {tool_name}"
        return spec.handler(args, ctx)

    def test_load_config_defaults_to_tiered_and_supports_per_repo_overrides(self) -> None:
        cfg_file = self.root / "config.json"
        cfg_file.write_text(
            json.dumps(
                {
                    "allowed_roots": [str(self.repo)],
                    "lifecycle_gate_overrides": {str(self.repo): "strict"},
                }
            ),
            encoding="utf-8",
        )
        loaded = load_config(config_path_override=str(cfg_file))
        self.assertEqual(loaded.lifecycle_gate, "tiered")
        self.assertEqual(loaded.lifecycle_gate_for(None), "tiered")
        self.assertEqual(loaded.lifecycle_gate_for(str(self.repo)), "strict")

    def test_tiered_gate_blocks_without_conversation_allows_single_file_and_requires_plan_for_multi(self) -> None:
        # 1) No active conversation -> blocked fail-closed
        blocked = self._call(
            "apply_patch",
            {
                "project_dir": str(self.repo),
                "file_path": "a.py",
                "edits": [{"old_text": "return x + y", "new_text": "return x + y + 0"}],
            },
        )
        self.assertFalse(blocked["ok"])
        self.assertTrue(blocked["lifecycle_gate_blocked"])
        self.assertEqual(blocked["next_action"]["tool"], "conversation_upsert")

        # 2) Start conversation -> 1 existing file edit allowed immediately without plan_validate
        conv = self._call(
            "conversation_upsert",
            {
                "project_dir": str(self.repo),
                "title": "Fix add helper",
                "status": "active",
            },
        )
        self.assertTrue(conv["ok"])

        ok_one = self._call(
            "apply_patch",
            {
                "project_dir": str(self.repo),
                "file_path": "a.py",
                "edits": [{"old_text": "return x + y", "new_text": "return x + y + 1"}],
            },
        )
        self.assertTrue(ok_one["ok"], msg=str(ok_one))

        # 3) Editing a 2nd unique file in tiered mode requires plan_validate first
        blocked_second = self._call(
            "apply_patch",
            {
                "project_dir": str(self.repo),
                "file_path": "b.py",
                "edits": [{"old_text": "return x * y", "new_text": "return x * y * 1"}],
            },
        )
        self.assertFalse(blocked_second["ok"])
        self.assertTrue(blocked_second["lifecycle_gate_blocked"])
        self.assertEqual(blocked_second["next_action"]["tool"], "plan_validate")

        # 4) Run plan_validate (only listing a.py & b.py) -> unblocks b.py edit
        pv = self._call(
            "plan_validate",
            {
                "project_dir": str(self.repo),
                "tasks": [
                    {
                        "id": "t1",
                        "title": "Update math helpers",
                        "target_files": ["a.py", "b.py"],
                        "gate_level": "hard_gate",
                        "done_when": ["compliance_pass"],
                    }
                ],
            },
        )
        self.assertTrue(pv["ok"], msg=str(pv))

        ok_second = self._call(
            "apply_patch",
            {
                "project_dir": str(self.repo),
                "file_path": "b.py",
                "edits": [{"old_text": "return x * y", "new_text": "return x * y * 1"}],
            },
        )
        self.assertTrue(ok_second["ok"], msg=str(ok_second))

        # 5) Edit an unplanned file c.py -> recorded as unplanned scope drift
        ok_drift = self._call(
            "apply_patch",
            {
                "project_dir": str(self.repo),
                "file_path": "c.py",
                "create_content": "def sub(x, y):\n    return x - y\n",
            },
        )
        self.assertTrue(ok_drift["ok"], msg=str(ok_drift))

        summary = compute_gate_telemetry_summary(self.state_dir, self.cfg)
        repo_row = summary["repos"][0]
        self.assertEqual(repo_row["conversations_count"], 1)
        self.assertEqual(repo_row["total_patches"], 3)
        self.assertGreater(repo_row["unplanned_scope_drift"], 0.0)

    def test_strict_gate_blocks_even_single_file_until_plan_validate(self) -> None:
        self.cfg.lifecycle_gate = "strict"
        self._call(
            "conversation_upsert",
            {"project_dir": str(self.repo), "title": "Strict edit", "status": "active"},
        )
        blocked = self._call(
            "apply_patch",
            {
                "project_dir": str(self.repo),
                "file_path": "a.py",
                "edits": [{"old_text": "return x + y", "new_text": "return x + y + 2"}],
            },
        )
        self.assertFalse(blocked["ok"])
        self.assertEqual(blocked["gate_mode"], "strict")
        self.assertEqual(blocked["next_action"]["tool"], "plan_validate")

    def test_commit_gate_blocks_open_hard_gate_task_and_detects_72h_fixup(self) -> None:
        conv1 = self._call(
            "conversation_upsert",
            {"project_dir": str(self.repo), "title": "Feature A", "status": "active"},
        )["conversation"]["conversation_id"]
        t1 = self._call(
            "task_upsert",
            {
                "project_dir": str(self.repo),
                "conversation_id": conv1,
                "title": "Run full tests",
                "status": "in_progress",
                "gate_level": "hard_gate",
            },
        )["task"]["task_id"]

        self._call(
            "apply_patch",
            {
                "project_dir": str(self.repo),
                "file_path": "a.py",
                "edits": [{"old_text": "return x + y", "new_text": "return x + y + 5"}],
            },
        )
        # Blocked by open hard_gate task even if skip_quality_gate=True
        blocked_commit = self._call(
            "git_commit",
            {
                "project_dir": str(self.repo),
                "files": ["a.py"],
                "subject": "feat: add offset",
                "skip_quality_gate": True,
            },
        )
        self.assertFalse(blocked_commit["ok"])
        self.assertTrue(blocked_commit["lifecycle_gate_blocked"])

        # Complete hard_gate task -> commit succeeds
        self._call(
            "task_upsert",
            {
                "project_dir": str(self.repo),
                "conversation_id": conv1,
                "task_id": t1,
                "status": "done",
            },
        )
        ok_commit = self._call(
            "git_commit",
            {
                "project_dir": str(self.repo),
                "files": ["a.py"],
                "subject": "feat: add offset",
                "skip_quality_gate": True,
            },
        )
        self.assertTrue(ok_commit["ok"], msg=str(ok_commit))

        # Close conv1, start conv2, commit a fix touching a.py -> conv1 gets 72h fixup credit
        WorkflowStore(state_dir=self.state_dir).upsert_conversation(
            project_dir=str(self.repo), conversation_id=conv1, status="completed"
        )
        conv2 = self._call(
            "conversation_upsert",
            {"project_dir": str(self.repo), "title": "Hotfix A", "status": "active", "force_new": True},
        )["conversation"]["conversation_id"]
        record_commit_event(
            self.state_dir,
            self.cfg,
            str(self.repo),
            sha="deadbeef",
            subject="fix(math): correct offset in a.py",
            files=["a.py"],
            git_branch="feature/gate-test",
            explicit_cid=conv2,
        )

        # Record a failed job -> patch -> passed job loop (idempotent on duplicate job_id)
        record_job_outcome(self.state_dir, self.cfg, str(self.repo), "job_1", failed=True, deja_vu_matched=True, explicit_cid=conv2)
        record_job_outcome(self.state_dir, self.cfg, str(self.repo), "job_1", failed=True, deja_vu_matched=True, explicit_cid=conv2)
        record_patch_event(self.state_dir, self.cfg, str(self.repo), ["a.py"], explicit_cid=conv2)
        record_job_outcome(self.state_dir, self.cfg, str(self.repo), "job_2", failed=False, explicit_cid=conv2)

        summary = compute_gate_telemetry_summary(self.state_dir, self.cfg)
        repo_row = summary["repos"][0]
        self.assertGreater(repo_row["post_commit_fixup_rate"], 0.0)
        self.assertEqual(repo_row["deja_vu_rate"], 1.0)
        self.assertGreater(repo_row["avg_test_fix_loops"], 0.0)

        # Dashboard snapshot & HTML integration
        snap = build_dashboard_snapshot(self.cfg, include_agent_health=False)
        self.assertIn("gate_telemetry", snap)
        self.assertEqual(snap["server"]["lifecycle_gate"], "tiered")
        self.assertIn("telemetryBox", DASHBOARD_HTML)

    def test_decision_policy_engine_all_branches(self) -> None:
        # < 5 samples -> COLLECTING_DATA
        d_collect = evaluate_gate_decision({"conversations_count": 3}, "tiered")
        self.assertEqual(d_collect["recommendation"], "COLLECTING_DATA")

        # Healthy tiered -> KEEP_TIERED
        d_keep = evaluate_gate_decision(
            {
                "conversations_count": 20,
                "post_commit_fixup_rate": 0.05,
                "patch_churn_ratio": 1.6,
                "avg_test_fix_loops": 0.8,
                "unplanned_scope_drift": 0.10,
                "deja_vu_rate": 0.0,
                "gate_overhead_rate": 0.08,
                "compliance_theater_index": 0.0,
            },
            "tiered",
        )
        self.assertEqual(d_keep["recommendation"], "KEEP_TIERED")

        # >= 2 red metrics with low overhead -> UPGRADE_TO_STRICT
        d_upgrade = evaluate_gate_decision(
            {
                "conversations_count": 20,
                "post_commit_fixup_rate": 0.22,
                "patch_churn_ratio": 3.4,
                "avg_test_fix_loops": 1.2,
                "unplanned_scope_drift": 0.30,
                "deja_vu_rate": 0.04,
                "gate_overhead_rate": 0.10,
                "compliance_theater_index": 0.05,
            },
            "tiered",
        )
        self.assertEqual(d_upgrade["recommendation"], "UPGRADE_TO_STRICT")
        self.assertGreaterEqual(len(d_upgrade["red_metrics"]), 2)

        # High fixup + high compliance theater -> STRENGTHEN_TESTS (do not blindly tighten gate)
        d_tests = evaluate_gate_decision(
            {
                "conversations_count": 20,
                "post_commit_fixup_rate": 0.25,
                "patch_churn_ratio": 2.0,
                "avg_test_fix_loops": 1.0,
                "unplanned_scope_drift": 0.10,
                "deja_vu_rate": 0.05,
                "gate_overhead_rate": 0.12,
                "compliance_theater_index": 0.35,
            },
            "tiered",
        )
        self.assertEqual(d_tests["recommendation"], "STRENGTHEN_TESTS")

    def test_worktree_telemetry_rolls_up_into_canonical_repo(self) -> None:
        import os
        from codeleash.config import canonical_repo_dir

        wt_managed = self.repo / ".worktrees" / "fix-ssi-ws-keepalive"
        wt_claude = self.repo / ".claude" / "worktrees" / "chart-engine"
        wt_claude.mkdir(parents=True, exist_ok=True)
        # wt_managed intentionally does not exist on disk (simulates already-deleted worktree)

        self.assertEqual(
            canonical_repo_dir(str(wt_managed), self.cfg.allowed_roots),
            os.path.realpath(str(self.repo)),
        )
        self.assertEqual(
            canonical_repo_dir(str(wt_claude), self.cfg.allowed_roots),
            os.path.realpath(str(self.repo)),
        )

        # Per-repo overrides apply to worktrees under the repo
        self.cfg.lifecycle_gate_overrides = {os.path.realpath(str(self.repo)): "strict"}
        self.cfg.subagent_review_gate_overrides = {os.path.realpath(str(self.repo)): "on"}
        self.cfg.sandbox_mode_overrides = {os.path.realpath(str(self.repo)): "on"}
        self.assertEqual(self.cfg.lifecycle_gate_for(str(wt_managed)), "strict")
        self.assertEqual(self.cfg.subagent_review_gate_for(str(wt_claude)), "on")
        self.assertEqual(self.cfg.sandbox_mode_for(str(wt_claude)), "on")
        self.cfg.lifecycle_gate_overrides = {}

        store = WorkflowStore(state_dir=self.state_dir)
        # Conv 1 in deleted managed worktree: 1 patch + 1 feature commit
        c1 = store.upsert_conversation(
            conversation_id="conv_wt_managed",
            project_dir=str(wt_managed),
            title="Worktree feature",
            status="active",
            git_branch="fix/ws-keepalive",
        )["conversation"]["conversation_id"]
        record_patch_event(self.state_dir, self.cfg, str(wt_managed), ["a.py"], explicit_cid=c1)
        record_commit_event(
            self.state_dir,
            self.cfg,
            str(wt_managed),
            sha="1111111",
            subject="feat: ws keepalive",
            files=["a.py"],
            git_branch="fix/ws-keepalive",
            explicit_cid=c1,
        )

        # Conv 2 in .claude/worktrees: 2 patches
        c2 = store.upsert_conversation(
            conversation_id="conv_wt_claude",
            project_dir=str(wt_claude),
            title="Chart engine worktree",
            status="active",
            git_branch="feat/chart-engine",
        )["conversation"]["conversation_id"]
        record_patch_event(self.state_dir, self.cfg, str(wt_claude), ["b.py"], explicit_cid=c2)
        record_patch_event(self.state_dir, self.cfg, str(wt_claude), ["b.py"], explicit_cid=c2)

        # Conv 3 in main repo: 72h follow-up fixup commit touching a.py from Conv 1's worktree
        c3 = store.upsert_conversation(
            conversation_id="conv_main_hotfix",
            project_dir=str(self.repo),
            title="Main repo hotfix",
            status="active",
            git_branch="main",
        )["conversation"]["conversation_id"]
        record_commit_event(
            self.state_dir,
            self.cfg,
            str(self.repo),
            sha="2222222",
            subject="fix: ws keepalive reconnect",
            files=["a.py"],
            git_branch="main",
            explicit_cid=c3,
        )

        summary = compute_gate_telemetry_summary(self.state_dir, self.cfg)
        # All 3 conversations (2 worktrees + main) must collapse into 1 canonical repo row
        self.assertEqual(len(summary["repos"]), 1)
        repo_row = summary["repos"][0]
        self.assertEqual(repo_row["name"], self.repo.name)
        self.assertEqual(repo_row["project_dir"], os.path.realpath(str(self.repo)))
        self.assertEqual(repo_row["conversations_count"], 3)
        self.assertEqual(repo_row["total_patches"], 3)
        self.assertEqual(repo_row["commits_count"], 2)
        # Cross-worktree 72h fixup (1 fixup across 2 commits -> 0.5)
        self.assertAlmostEqual(repo_row["post_commit_fixup_rate"], 0.5, places=4)


if __name__ == "__main__":
    unittest.main()
