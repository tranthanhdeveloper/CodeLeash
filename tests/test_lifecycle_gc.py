"""Unit tests for P0+P1 lifecycle teardown, active process guard, and deterministic state GC."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from codeleash.config import RootGuard, ServerConfig
from codeleash.gc import (
    delete_project_index,
    index_db_path_for,
    path_matches_prefix,
    prune_checkpoints,
    prune_jobs,
    prune_orphan_indexes,
    run_state_gc,
)
from codeleash.indexer import CodeIndexer
from codeleash.jobs import JobManager
from codeleash.registry import Registry, ToolContext
from codeleash.runner import CommandRunner
from codeleash.services import ServiceManager
from codeleash.tools import register_all_tools
from codeleash.workflow import WorkflowStore


def _init_git_repo(repo_dir: Path) -> None:
    subprocess.run(["git", "init", "-b", "main"], cwd=repo_dir, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "test@codeleash.dev"], cwd=repo_dir, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "CodeLeash Test"], cwd=repo_dir, check=True, capture_output=True)
    (repo_dir / "app.py").write_text("def hello():\n    return 'world'\n", encoding="utf-8")
    subprocess.run(["git", "add", "app.py"], cwd=repo_dir, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=repo_dir, check=True, capture_output=True)


class TestLifecycleAndGC(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="codeleash_gc_test_")
        self.root = Path(self._tmp.name).resolve()
        self.state_dir = self.root / "state"
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.repo = self.root / "repo"
        self.repo.mkdir(parents=True, exist_ok=True)
        _init_git_repo(self.repo)

        self.cfg = ServerConfig(
            allowed_roots=[str(self.root)],
            audit_log_path=self.state_dir / "audit.jsonl",
        )
        self.guard = RootGuard(self.cfg)
        self.runner = CommandRunner(self.cfg, allow_agent_delegate=False)
        self.services = ServiceManager(self.cfg)
        self.jobs = JobManager(self.cfg, allow_agent_delegate=False)
        self.registry = Registry()
        register_all_tools(self.registry)

    def tearDown(self) -> None:
        self.services.stop_all()
        self.jobs.cancel_all()
        self.runner.cancel_all()
        self._tmp.cleanup()

    def _ctx(self, meta: dict | None = None) -> ToolContext:
        return ToolContext(
            config=self.cfg,
            guard=self.guard,
            runner=self.runner,
            services=self.services,
            jobs=self.jobs,
            meta=meta or {},
        )

    def _call(self, name: str, args: dict, meta: dict | None = None) -> dict:
        spec = self.registry.get_tool(name)
        assert spec is not None, f"Tool {name} not registered"
        return spec.handler(args, self._ctx(meta))

    def test_path_matches_prefix_strict_boundary(self) -> None:
        self.assertTrue(path_matches_prefix("/tmp/repo/.worktrees/foo", "/tmp/repo/.worktrees/foo"))
        self.assertTrue(path_matches_prefix("/tmp/repo/.worktrees/foo/sub", "/tmp/repo/.worktrees/foo"))
        self.assertFalse(path_matches_prefix("/tmp/repo/.worktrees/foo-2", "/tmp/repo/.worktrees/foo"))

    def test_prune_checkpoints_ttl_cap_and_missing_project(self) -> None:
        cp_dir = self.state_dir / "checkpoints"
        cp_dir.mkdir(parents=True, exist_ok=True)
        now = time.time()

        # 3 fresh checkpoints for active repo (cap=2 should prune oldest 1)
        for i, age_sec in enumerate([10, 20, 30]):
            d = cp_dir / f"cp_live_{i}"
            d.mkdir()
            (d / "original.bin").write_bytes(b"x" * 100)
            (d / "meta.json").write_text(
                json.dumps({"checkpoint_id": d.name, "created_at": now - age_sec, "project_dir": str(self.repo)}),
                encoding="utf-8",
            )

        # 1 expired checkpoint for active repo
        d_exp = cp_dir / "cp_expired"
        d_exp.mkdir()
        (d_exp / "original.bin").write_bytes(b"y" * 200)
        (d_exp / "meta.json").write_text(
            json.dumps({"checkpoint_id": d_exp.name, "created_at": now - 20 * 86400, "project_dir": str(self.repo)}),
            encoding="utf-8",
        )

        # 1 fresh checkpoint for a deleted worktree path
        d_missing = cp_dir / "cp_missing_wt"
        d_missing.mkdir()
        (d_missing / "original.bin").write_bytes(b"z" * 150)
        (d_missing / "meta.json").write_text(
            json.dumps(
                {
                    "checkpoint_id": d_missing.name,
                    "created_at": now - 5,
                    "project_dir": str(self.repo / ".worktrees" / "deleted-wt"),
                }
            ),
            encoding="utf-8",
        )

        preview = prune_checkpoints(self.state_dir, max_per_project=2, ttl_days=14, dry_run=True)
        self.assertEqual(preview["scanned"], 5)
        self.assertEqual(preview["deleted"], 3)
        self.assertTrue(d_exp.exists() and d_missing.exists())

        res = prune_checkpoints(self.state_dir, max_per_project=2, ttl_days=14, dry_run=False)
        self.assertEqual(res["deleted"], 3)
        self.assertEqual(res["kept"], 2)
        self.assertGreater(res["freed_bytes"], 0)
        self.assertTrue((cp_dir / "cp_live_0").exists())
        self.assertTrue((cp_dir / "cp_live_1").exists())
        self.assertFalse((cp_dir / "cp_live_2").exists())
        self.assertFalse(d_exp.exists())
        self.assertFalse(d_missing.exists())

    def test_prune_jobs_protects_running_and_cleans_finished_and_orphans(self) -> None:
        jobs_dir = self.state_dir / "jobs"
        jobs_dir.mkdir(parents=True, exist_ok=True)
        now = time.time()

        # Running job must never be deleted even if old
        (jobs_dir / "job_running.json").write_text(
            json.dumps({"job_id": "job_running", "status": "running", "started_at": now - 30 * 86400}),
            encoding="utf-8",
        )
        (jobs_dir / "job_running.log").write_text("running...\n", encoding="utf-8")

        # Expired done job
        (jobs_dir / "job_old_done.json").write_text(
            json.dumps({"job_id": "job_old_done", "status": "done", "finished_at": now - 10 * 86400}),
            encoding="utf-8",
        )
        (jobs_dir / "job_old_done.log").write_text("old log\n", encoding="utf-8")

        # Recent done job
        (jobs_dir / "job_recent_done.json").write_text(
            json.dumps({"job_id": "job_recent_done", "status": "done", "finished_at": now - 60}),
            encoding="utf-8",
        )

        # Orphan log older than 1 day
        orphan_log = jobs_dir / "job_orphan_no_meta.log"
        orphan_log.write_text("orphan\n", encoding="utf-8")
        old_t = now - 2 * 86400
        os.utime(orphan_log, (old_t, old_t))

        res = prune_jobs(self.state_dir, active_job_ids={"job_running"}, max_files=10, ttl_days=7, dry_run=False)
        self.assertEqual(res["deleted"], 1)
        self.assertEqual(res["orphan_logs_deleted"], 1)
        self.assertTrue((jobs_dir / "job_running.json").exists())
        self.assertTrue((jobs_dir / "job_recent_done.json").exists())
        self.assertFalse((jobs_dir / "job_old_done.json").exists())
        self.assertFalse((jobs_dir / "job_old_done.log").exists())
        self.assertFalse(orphan_log.exists())

    def test_orphan_index_pruning_and_explicit_delete(self) -> None:
        idx = CodeIndexer(state_dir=self.state_dir / "indexes")
        ephemeral_dir = self.root / "ephemeral_proj"
        ephemeral_dir.mkdir()
        (ephemeral_dir / "mod.py").write_text("def foo():\n    return 1\n", encoding="utf-8")

        idx.sync_project(str(self.repo))
        idx.sync_project(str(ephemeral_dir))

        live_db = index_db_path_for(self.state_dir, str(self.repo))
        eph_db = index_db_path_for(self.state_dir, str(ephemeral_dir))
        self.assertTrue(live_db.exists())
        self.assertTrue(eph_db.exists())

        shutil.rmtree(ephemeral_dir)
        preview = prune_orphan_indexes(self.state_dir, dry_run=True)
        self.assertEqual(preview["deleted"], 1)
        self.assertTrue(eph_db.exists())

        cleaned = prune_orphan_indexes(self.state_dir, dry_run=False)
        self.assertEqual(cleaned["deleted"], 1)
        self.assertFalse(eph_db.exists())
        self.assertTrue(live_db.exists())

        del_res = delete_project_index(self.state_dir, str(self.repo))
        self.assertTrue(del_res["deleted"])
        self.assertFalse(live_db.exists())

    def test_worktree_remove_active_process_guard_and_index_cleanup(self) -> None:
        store = WorkflowStore(state_dir=self.state_dir)
        store.upsert_conversation(project_dir=str(self.repo), conversation_id="conv_wt_guard", title="WT Guard Test")

        created = self._call(
            "git_worktree_create",
            {"project_dir": str(self.repo), "name": "guard-wt", "conversation_id": "conv_wt_guard"},
        )
        self.assertTrue(created["ok"])
        self.assertEqual(created["bound_conversation_id"], "conv_wt_guard")
        wt_path = created["worktree_path"]

        # Create SQLite index for the worktree
        CodeIndexer(state_dir=self.state_dir / "indexes").sync_project(wt_path)
        wt_db = index_db_path_for(self.state_dir, wt_path)
        self.assertTrue(wt_db.exists())

        # Start a running service inside the worktree
        svc = self.services.start(
            name="wt-sleep",
            cmd=[sys.executable, "-c", "import time; time.sleep(30)"],
            cwd=wt_path,
            conversation_id="conv_wt_guard",
        )
        self.assertTrue(svc["running"])

        # Fail-closed without stop_processes=True
        blocked = self._call(
            "git_worktree_remove",
            {"project_dir": str(self.repo), "target": "guard-wt"},
        )
        self.assertFalse(blocked["ok"])
        self.assertTrue(blocked["blocked"])
        self.assertEqual(len(blocked["active_services"]), 1)

        # Succeeds with stop_processes=True, stops service, removes worktree & cleans SQLite index
        removed = self._call(
            "git_worktree_remove",
            {"project_dir": str(self.repo), "target": "guard-wt", "stop_processes": True, "delete_branch": True},
        )
        self.assertTrue(removed["ok"])
        self.assertEqual(len(removed["stopped_services"]), 1)
        self.assertTrue(removed["index_cleanup"]["deleted"])
        self.assertFalse(os.path.exists(wt_path))
        self.assertFalse(wt_db.exists())

    def test_conversation_close_fail_closed_dirty_and_clean_teardown(self) -> None:
        store = WorkflowStore(state_dir=self.state_dir)
        store.upsert_conversation(project_dir=str(self.repo), conversation_id="conv_close_1", title="Close Flow")

        created = self._call(
            "git_worktree_create",
            {"project_dir": str(self.repo), "name": "close-wt", "conversation_id": "conv_close_1"},
        )
        self.assertTrue(created["ok"])
        wt_path = created["worktree_path"]

        # Bind both a service and a background job to this conversation
        self.services.start(
            name="conv-svc",
            cmd=[sys.executable, "-c", "import time; time.sleep(30)"],
            cwd=wt_path,
            conversation_id="conv_close_1",
        )
        self.jobs.start(
            name="conv-job",
            cmd=[sys.executable, "-c", "import time; time.sleep(30)"],
            cwd=wt_path,
            initial_wait_sec=0,
            conversation_id="conv_close_1",
        )

        # Dirty the worktree -> conversation_close(remove_worktree=True) must fail-closed
        dirty_file = Path(wt_path) / "uncommitted.txt"
        dirty_file.write_text("wip\n", encoding="utf-8")
        blocked = self._call(
            "conversation_close",
            {"conversation_id": "conv_close_1", "remove_worktree": True, "stop_processes": False},
        )
        self.assertFalse(blocked["ok"])
        self.assertTrue(blocked["blocked"])
        # Conversation must still be active
        still_active = store.get_conversation(conversation_id="conv_close_1")
        self.assertEqual(still_active["conversation"]["status"], "active")

        # Clean up dirty file, preview with dry_run=True
        dirty_file.unlink()
        preview = self._call(
            "conversation_close",
            {"conversation_id": "conv_close_1", "remove_worktree": True, "dry_run": True},
        )
        self.assertTrue(preview["ok"])
        self.assertTrue(preview["dry_run"])
        self.assertEqual(len(preview["active_services"]), 1)
        self.assertEqual(len(preview["active_jobs"]), 1)

        # Execute full clean teardown
        closed = self._call(
            "conversation_close",
            {
                "conversation_id": "conv_close_1",
                "summary": "All done",
                "remove_worktree": True,
                "delete_branch": True,
                "run_gc": True,
            },
        )
        self.assertTrue(closed["ok"])
        self.assertEqual(closed["conversation"]["status"], "completed")
        self.assertEqual(len(closed["stopped_services"]), 1)
        self.assertEqual(len(closed["cancelled_jobs"]), 1)
        self.assertTrue(closed["worktree_result"]["ok"])
        self.assertFalse(os.path.exists(wt_path))
        self.assertTrue(closed["gc_result"]["ok"])

    def test_workspace_gc_tool_defaults_dry_run(self) -> None:
        res = self._call("workspace_gc", {})
        self.assertTrue(res["ok"])
        self.assertTrue(res["dry_run"])
        self.assertIn("checkpoints", res)
        self.assertIn("jobs", res)
        self.assertIn("indexes", res)


if __name__ == "__main__":
    unittest.main()
