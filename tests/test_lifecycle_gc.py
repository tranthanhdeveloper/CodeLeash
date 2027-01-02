"""Unit tests for P0+P1 lifecycle teardown, active process guard, and deterministic state GC."""

from __future__ import annotations

import base64
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from codeleash.config import RootGuard, ServerConfig
from codeleash.gc import (
    delete_project_index,
    index_db_path_for,
    path_matches_prefix,
    prune_checkpoints,
    prune_jobs,
    prune_orphan_indexes,
    prune_temp_files,
    run_state_gc,
    temp_screenshots_dir,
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
        self.assertIn("temp_files", res)

    def test_prune_temp_files_ttl_and_cap(self) -> None:
        shots = temp_screenshots_dir(self.state_dir)
        shots.mkdir(parents=True, exist_ok=True)
        now = time.time()
        names = ["shot_old.png", "shot_1.png", "shot_2.png", "shot_3.png"]
        for idx, fname in enumerate(names):
            p = shots / fname
            p.write_bytes(b"x" * 64)
            ts = now - (10 * 86400) if idx == 0 else now - (idx * 10)
            os.utime(p, (ts, ts))

        dry = prune_temp_files(self.state_dir, max_files=2, ttl_days=3, dry_run=True)
        self.assertEqual(dry["scanned"], 4)
        self.assertEqual(dry["deleted"], 2)
        self.assertTrue((shots / "shot_old.png").exists())

        real = run_state_gc(self.state_dir, max_temp_files=2, temp_ttl_days=3, dry_run=False)
        self.assertTrue(real["ok"])
        self.assertEqual(real["temp_files"]["deleted"], 2)
        self.assertFalse((shots / "shot_old.png").exists())
        self.assertFalse((shots / "shot_3.png").exists())
        self.assertTrue((shots / "shot_1.png").exists())
        self.assertTrue((shots / "shot_2.png").exists())

    def test_simulator_screenshot_managed_temp_and_read_image_security(self) -> None:
        # Realistic setup: only self.repo is in allowed_roots; self.state_dir is OUTSIDE allowed_roots
        strict_cfg = ServerConfig(
            allowed_roots=[str(self.repo)],
            audit_log_path=self.state_dir / "audit.jsonl",
        )
        strict_guard = RootGuard(strict_cfg)
        strict_ctx = ToolContext(
            config=strict_cfg,
            guard=strict_guard,
            runner=self.runner,
            services=self.services,
            jobs=self.jobs,
            meta={},
        )
        # Valid 1x1 transparent PNG
        tiny_png = base64.b64decode(
            "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNkYAAAAAYAAjCB0C8AAAAASUVORK5CYII="
        )

        def fake_run(cmd: list[str], **kwargs) -> dict:
            if len(cmd) >= 6 and cmd[:3] == ["xcrun", "simctl", "io"] and cmd[4] == "screenshot":
                Path(cmd[5]).write_bytes(tiny_png)
                return {"ok": True, "exit_code": 0, "stdout": "", "stderr": ""}
            if cmd and cmd[0] == "git":
                if "rev-parse" in cmd:
                    return {"ok": True, "exit_code": 0, "stdout": "0123456789abcdef\n", "stderr": ""}
                return {"ok": True, "exit_code": 0, "stdout": "", "stderr": ""}
            return {"ok": True, "exit_code": 0, "stdout": "", "stderr": ""}

        sim_tool = self.registry.get_tool("xcode_simulator_control")
        img_tool = self.registry.get_tool("read_image")
        self.assertIsNotNone(sim_tool)
        self.assertIsNotNone(img_tool)

        with patch.object(self.runner, "run", side_effect=fake_run):
            # Default: saved in managed_temp without requiring project_dir
            res = sim_tool.handler({"action": "screenshot", "output_filename": "login_ui.png"}, strict_ctx)
            self.assertTrue(res["ok"])
            self.assertEqual(res["storage"], "managed_temp")
            shot_path = res["screenshot_path"]
            self.assertTrue(path_matches_prefix(shot_path, str(temp_screenshots_dir(self.state_dir))))
            self.assertFalse(path_matches_prefix(shot_path, str(self.repo)))

            # read_image must succeed on managed_temp screenshot even when state_dir is outside allowed_roots
            img_res = img_tool.handler({"file_path": shot_path, "max_dimension": 0}, strict_ctx)
            self.assertTrue(img_res["ok"])
            self.assertEqual(img_res["mime_type"], "image/png")
            self.assertEqual(img_res["width"], 1)

            # Symlink escape inside managed screenshots dir must be blocked fail-closed
            outside_secret = self.root / "outside.png"
            outside_secret.write_bytes(tiny_png)
            evil_link = temp_screenshots_dir(self.state_dir) / "escape.png"
            evil_link.symlink_to(outside_secret)
            with self.assertRaises(PermissionError):
                img_tool.handler({"file_path": str(evil_link)}, strict_ctx)
            evil_link.unlink()

            # Path traversal in output_filename must be rejected
            with self.assertRaises(ValueError):
                sim_tool.handler({"action": "screenshot", "output_filename": "../escape.png"}, strict_ctx)

            # Explicit save_in_project=True preserves legacy behavior
            proj_res = sim_tool.handler(
                {
                    "action": "screenshot",
                    "project_dir": str(self.repo),
                    "save_in_project": True,
                    "output_filename": "in_repo.png",
                },
                strict_ctx,
            )
            self.assertTrue(proj_res["ok"])
            self.assertEqual(proj_res["storage"], "project")
            self.assertTrue(path_matches_prefix(proj_res["screenshot_path"], str(self.repo)))
            self.assertTrue((self.repo / "in_repo.png").is_file())

    def test_simulator_screenshot_does_not_create_stray_git_arg_files(self) -> None:
        tiny_png = base64.b64decode(
            "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNkYAAAAAYAAjCB0C8AAAAASUVORK5CYII="
        )

        def fake_run(cmd: list[str], **kwargs) -> dict:
            if len(cmd) >= 6 and cmd[:3] == ["xcrun", "simctl", "io"] and cmd[4] == "screenshot":
                Path(cmd[5]).write_bytes(tiny_png)
                return {"ok": True, "exit_code": 0, "stdout": "", "stderr": ""}
            if cmd and cmd[0] == "git":
                if "rev-parse" in cmd:
                    return {"ok": True, "exit_code": 0, "stdout": "abcdef0123456789\n", "stderr": ""}
                return {"ok": True, "exit_code": 0, "stdout": "", "stderr": ""}
            return {"ok": True, "exit_code": 0, "stdout": "", "stderr": ""}

        sim_tool = self.registry.get_tool("xcode_simulator_control")
        self.assertIsNotNone(sim_tool)
        cwd_path = Path(os.getcwd())
        had_head_in_cwd = (cwd_path / "HEAD").exists()
        had_uall_in_cwd = (cwd_path / "-uall").exists()

        with patch.object(self.runner, "run", side_effect=fake_run):
            res = sim_tool.handler(
                {
                    "action": "screenshot",
                    "project_dir": str(self.repo),
                    "save_in_project": True,
                    "output_filename": "clean_shot.png",
                },
                self._ctx(),
            )
        self.assertTrue(res["ok"])
        self.assertTrue((self.repo / "clean_shot.png").is_file())
        self.assertFalse((self.repo / "HEAD").exists())
        self.assertFalse((self.repo / "-uall").exists())
        if not had_head_in_cwd:
            self.assertFalse((cwd_path / "HEAD").exists())
        if not had_uall_in_cwd:
            self.assertFalse((cwd_path / "-uall").exists())

    def test_git_worktree_prune_stale_detection_and_opt_in_removal(self) -> None:
        def _backdate_worktree(wt_path: str, days: int = 10) -> None:
            old_ts = time.time() - (days * 86400)
            targets = [Path(wt_path), Path(wt_path) / ".git"]
            git_ptr = Path(wt_path) / ".git"
            if git_ptr.is_file():
                raw = git_ptr.read_text(encoding="utf-8").strip()
                if raw.startswith("gitdir:"):
                    admin_dir = Path(raw[len("gitdir:") :].strip())
                    targets.extend([admin_dir / "HEAD", admin_dir / "index"])
            for t in targets:
                if t.exists():
                    os.utime(t, (old_ts, old_ts))

        store = WorkflowStore(state_dir=self.state_dir)
        store.upsert_conversation(project_dir=str(self.repo), conversation_id="conv_active_wt", title="Active WT")

        wt_clean = self._call("git_worktree_create", {"project_dir": str(self.repo), "name": "stale-clean"})
        wt_dirty = self._call("git_worktree_create", {"project_dir": str(self.repo), "name": "stale-dirty"})
        wt_unmerged = self._call("git_worktree_create", {"project_dir": str(self.repo), "name": "stale-unmerged"})
        wt_conv = self._call(
            "git_worktree_create",
            {"project_dir": str(self.repo), "name": "stale-conv", "conversation_id": "conv_active_wt"},
        )
        wt_fresh = self._call("git_worktree_create", {"project_dir": str(self.repo), "name": "fresh-clean"})

        # Dirty worktree
        (Path(wt_dirty["worktree_path"]) / "wip.txt").write_text("uncommitted\n", encoding="utf-8")

        # Unmerged commit worktree
        unmerged_file = Path(wt_unmerged["worktree_path"]) / "feature.py"
        unmerged_file.write_text("x = 1\n", encoding="utf-8")
        subprocess.run(["git", "add", "feature.py"], cwd=wt_unmerged["worktree_path"], check=True, capture_output=True)
        subprocess.run(
            ["git", "commit", "-m", "unmerged work"], cwd=wt_unmerged["worktree_path"], check=True, capture_output=True
        )

        # Backdate the 4 stale candidates; leave wt_fresh recent
        for res in (wt_clean, wt_dirty, wt_unmerged, wt_conv):
            _backdate_worktree(res["worktree_path"], days=10)

        # Default prune: detects stale worktrees, does NOT delete them
        scan = self._call("git_worktree_prune", {"project_dir": str(self.repo), "stale_days": 7})
        self.assertTrue(scan["ok"])
        self.assertEqual(scan["stale_count"], 4)
        self.assertEqual(scan["safe_to_remove_count"], 1)
        self.assertEqual(scan["removed_stale_count"], 0)
        by_name = {item["name"]: item for item in scan["stale_worktrees"]}
        self.assertNotIn("fresh-clean", by_name)
        self.assertTrue(by_name["stale-clean"]["safe_to_remove"])
        self.assertFalse(by_name["stale-dirty"]["safe_to_remove"])
        self.assertTrue(any("dirty" in r for r in by_name["stale-dirty"]["protected_reasons"]))
        self.assertFalse(by_name["stale-unmerged"]["safe_to_remove"])
        self.assertTrue(any("unmerged_commits" in r for r in by_name["stale-unmerged"]["protected_reasons"]))
        self.assertFalse(by_name["stale-conv"]["safe_to_remove"])
        self.assertIn("active_conversation", by_name["stale-conv"]["protected_reasons"])

        # Opt-in removal: removes ONLY stale-clean + its merged branch, protects all others
        pruned = self._call(
            "git_worktree_prune",
            {
                "project_dir": str(self.repo),
                "stale_days": 7,
                "remove_stale": True,
                "delete_stale_branches": True,
            },
        )
        self.assertTrue(pruned["ok"])
        self.assertEqual(pruned["removed_stale_count"], 1)
        self.assertEqual(pruned["removed_stale"][0]["name"], "stale-clean")
        self.assertTrue(pruned["removed_stale"][0]["branch_deleted"])
        self.assertFalse(os.path.exists(wt_clean["worktree_path"]))
        self.assertTrue(os.path.exists(wt_dirty["worktree_path"]))
        self.assertTrue(os.path.exists(wt_unmerged["worktree_path"]))
        self.assertTrue(os.path.exists(wt_conv["worktree_path"]))
        self.assertTrue(os.path.exists(wt_fresh["worktree_path"]))


if __name__ == "__main__":
    unittest.main()
