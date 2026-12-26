"""Tests for the 5 feedback-driven hardening upgrades (BuildKit failure_parser, PR diff filters, multi-job status, verify allowlists, fail-closed auto-compliance)."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from typing import Any

from codeleash.config import RootGuard, ServerConfig
from codeleash.failure_parser import parse_test_failures
from codeleash.jobs import JobManager
from codeleash.quality_gate import QualityGateStore, compute_workspace_fingerprint
from codeleash.registry import Registry, ToolContext
from codeleash.runner import CommandRunner
from codeleash.services import ServiceManager
from codeleash.tools import compliance as compliance_tools
from codeleash.tools import editor as editor_tools
from codeleash.tools import github as github_tools
from codeleash.tools import jobs as jobs_tools
from codeleash.tools import workspace as workspace_tools


class TestBuildKitFailureParser(unittest.TestCase):
    def test_parses_pytest_cargo_and_go_inside_docker_buildkit(self) -> None:
        raw = "\n".join(
            [
                "#39 206.5 FAILED tests/test_orders.py::TestOrders::test_submit - AssertionError: expected 200",
                "#39 206.5 tests/test_orders.py:88: AssertionError",
                "#12 [builder 3/5] 1.23 error[E0308]: mismatched types",
                "#12 [builder 3/5] 1.23  --> src/main.rs:12:5",
                "#14 0.50 --- FAIL: TestEngine (0.01s)",
                "#14 0.50     engine_test.go:25: expected 1, got 2",
            ]
        )
        parsed = parse_test_failures(raw)
        self.assertGreaterEqual(parsed["total_failures"], 4)
        self.assertIn("pytest", parsed["detected_runners"])
        self.assertIn("cargo", parsed["detected_runners"])
        self.assertIn("go_test", parsed["detected_runners"])
        files = {f.get("file") for f in parsed["failures"]}
        self.assertIn("tests/test_orders.py", files)
        self.assertIn("src/main.rs", files)
        self.assertIn("engine_test.go", files)


class TestGitHubPrDiffFilters(unittest.TestCase):
    def setUp(self) -> None:
        self.sample_diff = (
            "diff --git a/package-lock.json b/package-lock.json\n"
            "--- a/package-lock.json\n+++ b/package-lock.json\n@@ -1 +1 @@\n-a\n+b\n"
            "diff --git a/data/symbols.txt b/data/symbols.txt\n"
            "--- a/data/symbols.txt\n+++ b/data/symbols.txt\n@@ -1 +1 @@\n-AAA\n+BBB\n"
            "diff --git a/src/engine.py b/src/engine.py\n"
            "--- a/src/engine.py\n+++ b/src/engine.py\n@@ -1 +1 @@\n-x = 1\n+x = 2\n"
            "diff --git a/rust/core/src/lib.rs b/rust/core/src/lib.rs\n"
            "--- a/rust/core/src/lib.rs\n+++ b/rust/core/src/lib.rs\n@@ -1 +1 @@\n-let a = 1;\n+let a = 2;\n"
        )

    def test_exclude_globs_drops_large_txt_keeps_code(self) -> None:
        res = github_tools._filter_noisy_pr_diff(self.sample_diff, exclude_globs=["*.txt"])
        self.assertEqual(res["filtered_files"], ["package-lock.json"])
        self.assertEqual(res["excluded_by_filter"], ["data/symbols.txt"])
        self.assertEqual(res["matched_files"], ["src/engine.py", "rust/core/src/lib.rs"])
        self.assertNotIn("data/symbols.txt", res["diff"])
        self.assertIn("src/engine.py", res["diff"])
        self.assertIn("rust/core/src/lib.rs", res["diff"])

    def test_file_paths_includes_only_selected_prefix(self) -> None:
        res = github_tools._filter_noisy_pr_diff(self.sample_diff, file_paths=["src/"])
        self.assertEqual(res["matched_files"], ["src/engine.py"])
        self.assertIn("data/symbols.txt", res["excluded_by_filter"])
        self.assertIn("rust/core/src/lib.rs", res["excluded_by_filter"])
        self.assertIn("src/engine.py", res["diff"])
        self.assertNotIn("lib.rs", res["diff"])

    def test_pattern_validation_blocks_flag_injection(self) -> None:
        with self.assertRaises(PermissionError):
            github_tools._validate_diff_pattern_list(["--exec=rm"], "exclude_globs")


class TestJobsAndVerifyHardening(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = (Path(self.tmp.name) / "repo").resolve()
        self.root.mkdir()
        self.state_dir = (Path(self.tmp.name) / "state").resolve()
        self.state_dir.mkdir()
        self.cfg = ServerConfig(
            allowed_roots=[str(self.root)],
            audit_log_path=self.state_dir / "audit.jsonl",
            agent_mode="off",
        )
        self.jobs = JobManager(self.cfg, allow_agent_delegate=False)
        self.registry = Registry()
        jobs_tools.register(self.registry)
        workspace_tools.register(self.registry)
        self.ctx = ToolContext(
            config=self.cfg,
            guard=RootGuard(self.cfg),
            runner=CommandRunner(self.cfg),
            services=ServiceManager(self.cfg),
            jobs=self.jobs,
        )

    def tearDown(self) -> None:
        self.jobs.cancel_all()
        self.tmp.cleanup()

    def _invoke(self, name: str, args: dict[str, Any]) -> dict[str, Any]:
        tool = self.registry.get_tool(name)
        assert tool is not None
        return tool.handler(args, self.ctx)

    def test_job_status_multi_wait_returns_early_on_first_completion(self) -> None:
        fast_script = self.root / "fast.py"
        slow_script = self.root / "slow.py"
        fast_script.write_text("import time; time.sleep(0.15); print('fast-ok')\n", encoding="utf-8")
        slow_script.write_text("import time; time.sleep(1.2); print('slow-ok')\n", encoding="utf-8")

        j1 = self._invoke(
            "job_start",
            {"project_dir": str(self.root), "binary": "python3", "args": ["fast.py"], "initial_wait_sec": 0},
        )
        j2 = self._invoke(
            "job_start",
            {"project_dir": str(self.root), "binary": "python3", "args": ["slow.py"], "initial_wait_sec": 0},
        )
        t0 = time.monotonic()
        res = self._invoke(
            "job_status",
            {"job_ids": [j1["job_id"], j2["job_id"]], "wait_sec": 5},
        )
        elapsed = time.monotonic() - t0
        self.assertTrue(res["any_done"])
        self.assertIn(j1["job_id"], res["completed_job_ids"])
        self.assertLess(elapsed, 2.5)
        if res["running_job_ids"]:
            self.assertEqual(res["next_action"]["args"]["job_ids"], res["running_job_ids"])

        # Wait for remaining job to finish
        final = self._invoke("job_status", {"job_ids": [j1["job_id"], j2["job_id"]], "wait_sec": 5})
        if not final["all_done"]:
            final = self._invoke("job_status", {"job_ids": final["running_job_ids"], "wait_sec": 5})
        self.assertTrue(final["all_done"])
        self.assertTrue(final["ok"])

    def test_job_start_blocks_docker_compose_down_with_hint(self) -> None:
        with self.assertRaises(PermissionError) as cm:
            self._invoke(
                "job_start",
                {"project_dir": str(self.root), "binary": "docker", "args": ["compose", "down"]},
            )
        self.assertIn("docker_compose_down", str(cm.exception))

    def test_run_verify_allows_agent_rules_script_and_blocks_outside_scripts(self) -> None:
        rules_dir = self.root / ".agent" / "rules" / "checks"
        rules_dir.mkdir(parents=True)
        ok_script = rules_dir / "ops_build_stamp.py"
        ok_script.write_text("print('stamp-ok')\n", encoding="utf-8")

        outside_script = self.root / "scripts_evil.py"
        outside_script.write_text("print('nope')\n", encoding="utf-8")

        res = self._invoke(
            "run_verify",
            {"project_dir": str(self.root), "binary": "python3", "args": [".agent/rules/checks/ops_build_stamp.py"]},
        )
        self.assertTrue(res["ok"])
        self.assertIn("stamp-ok", res["stdout"])

        with self.assertRaises(PermissionError):
            self._invoke(
                "run_verify",
                {"project_dir": str(self.root), "binary": "python3", "args": ["scripts_evil.py"]},
            )

        with self.assertRaises(PermissionError):
            self._invoke(
                "run_verify",
                {"project_dir": str(self.root), "binary": "python3", "args": ["-c", "print(1)"]},
            )


class TestAutoComplianceFailClosedGate(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.repo = (Path(self.tmp.name) / "repo").resolve()
        self.repo.mkdir()
        self.state_dir = (Path(self.tmp.name) / "state").resolve()
        self.state_dir.mkdir()
        self._git("init", "-b", "main")
        self._git("config", "user.email", "dev@example.com")
        self._git("config", "user.name", "Dev")
        (self.repo / ".mcp-policy.json").write_text(
            json.dumps(
                {
                    "version": 1,
                    "duplicate_check": {"enabled": False},
                    "banned_calls": [
                        {
                            "id": "no-eval",
                            "pattern": "eval(",
                            "severity": "error",
                            "message": "eval() is forbidden",
                            "replacement": "Use ast.literal_eval",
                            "extensions": [".py"],
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )
        (self.repo / "app.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
        self._git("add", ".")
        self._git("commit", "-m", "init")
        self._git("checkout", "-b", "feat/auto-gate")

        self.cfg = ServerConfig(
            allowed_roots=[str(self.repo)],
            audit_log_path=self.state_dir / "audit.jsonl",
            agent_mode="off",
        )
        self.registry = Registry()
        compliance_tools.register(self.registry)
        editor_tools.register(self.registry)
        self.ctx = ToolContext(
            config=self.cfg,
            guard=RootGuard(self.cfg),
            runner=CommandRunner(self.cfg),
            services=ServiceManager(self.cfg),
        )

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _git(self, *args: str) -> None:
        subprocess.run(["git", *args], cwd=self.repo, check=True, capture_output=True, text=True)

    def _invoke(self, name: str, args: dict[str, Any]) -> dict[str, Any]:
        tool = self.registry.get_tool(name)
        assert tool is not None
        return tool.handler(args, self.ctx)

    def test_blocks_when_tests_not_verified_never_bypasses(self) -> None:
        (self.repo / "app.py").write_text("def add(a, b):\n    return a + b + 1\n", encoding="utf-8")
        res = self._invoke(
            "git_commit",
            {"project_dir": str(self.repo), "files": ["app.py"], "subject": "feat: change add"},
        )
        self.assertFalse(res["ok"])
        self.assertTrue(res["quality_gate_blocked"])
        self.assertIn("run_verify_or_job", res["quality_gate"]["missing_checks"])

    def test_auto_compliance_passes_clean_file_when_tests_verified(self) -> None:
        (self.repo / "app.py").write_text("def add(a, b):\n    return a + b + 2\n", encoding="utf-8")
        fp = compute_workspace_fingerprint(str(self.repo), self.ctx.runner)
        QualityGateStore(state_dir=self.state_dir).record(
            project_dir=str(self.repo),
            kind="verify",
            fingerprint=fp["fingerprint"],
            passed=True,
            detail="docker build --target test",
        )
        res = self._invoke(
            "git_commit",
            {"project_dir": str(self.repo), "files": ["app.py"], "subject": "feat: verified clean edit"},
        )
        self.assertTrue(res["ok"], msg=str(res))
        self.assertTrue(res["quality_gate"]["ready_to_push"])

    def test_auto_compliance_fails_closed_on_real_violation(self) -> None:
        (self.repo / "app.py").write_text("def bad(x):\n    return eval(x)\n", encoding="utf-8")
        fp = compute_workspace_fingerprint(str(self.repo), self.ctx.runner)
        QualityGateStore(state_dir=self.state_dir).record(
            project_dir=str(self.repo),
            kind="verify",
            fingerprint=fp["fingerprint"],
            passed=True,
            detail="docker build --target test",
        )
        res = self._invoke(
            "git_commit",
            {"project_dir": str(self.repo), "files": ["app.py"], "subject": "feat: try sneaking eval"},
        )
        self.assertFalse(res["ok"])
        self.assertTrue(res["quality_gate_blocked"])
        self.assertTrue(res["auto_compliance_failed"])
        self.assertGreaterEqual(len(res["compliance_errors"]), 1)
        self.assertEqual(res["compliance_errors"][0]["rule_id"], "no-eval")

    def test_job_manager_delegates_all_allowed_binaries_to_launch_agent_when_root_covered(self) -> None:
        from unittest import mock
        from codeleash.jobs import JobManager

        auto_cfg = ServerConfig(
            allowed_roots=[str(self.repo)],
            audit_log_path=self.state_dir / "audit.jsonl",
            agent_mode="auto",
        )
        jm = JobManager(auto_cfg)
        health_ok = {
            "reachable": True,
            "ok": True,
            "allowed_roots": [str(self.repo)],
        }
        with mock.patch("codeleash.agent.check_agent_health", return_value=health_ok):
            self.assertTrue(jm._should_use_agent(["npm", "run", "check"], cwd=str(self.repo)))
            self.assertTrue(jm._should_use_agent(["python3", "pipeline_runner.py", "spec.json"], cwd=str(self.repo)))
            self.assertTrue(jm._should_use_agent(["cargo", "test"], cwd=str(self.repo)))
            # Unlisted cwd must fall back to local instead of hitting agent 403
            self.assertFalse(jm._should_use_agent(["npm", "run", "check"], cwd=str(Path(self.tmp.name).resolve() / "other")))

    def test_local_job_dead_pid_restored_fail_closed_not_rc_zero(self) -> None:
        from codeleash.jobs import JobManager

        jm = JobManager(self.cfg)
        job_id = "job_1798290000_dead01"
        meta_path = self.state_dir / "jobs" / f"{job_id}.json"
        meta_path.parent.mkdir(parents=True, exist_ok=True)
        meta_path.write_text(
            json.dumps(
                {
                    "job_id": job_id,
                    "name": "npm run check",
                    "cmd": ["npm", "run", "check"],
                    "cwd": str(self.repo),
                    "timeout_sec": 300,
                    "log_path": str(self.state_dir / "jobs" / f"{job_id}.log"),
                    "execution_backend": "local",
                    "pid": 999999,
                    "started_at": 1798290000.0,
                    "finished_at": None,
                    "status": "running",
                    "exit_code": None,
                }
            ),
            encoding="utf-8",
        )
        restored = jm.status(job_id, wait_sec=0)
        self.assertFalse(restored["ok"])
        self.assertEqual(restored["status"], "cancelled")
        self.assertEqual(restored["exit_code"], -1)
        self.assertTrue(restored.get("restored_from_disk"))

    def test_required_pipelines_blocks_subset_verify_on_push_and_passes_after_pipeline(self) -> None:
        from codeleash.jobs import JobManager
        from codeleash.quality_gate import QualityGateStore, compute_workspace_fingerprint
        from codeleash.tools import jobs as jobs_tools
        from codeleash.tools.compliance import ensure_quality_gate_for_write

        jobs_tools.register(self.registry)
        self.ctx.jobs = JobManager(self.cfg)

        # Attach a local bare remote so git_push reaches the Stateful Quality Gate
        bare = Path(self.tmp.name).resolve() / "origin_req.git"
        subprocess.run(["git", "init", "--bare", str(bare)], check=True, capture_output=True)
        self._git("remote", "add", "origin", str(bare))
        self._git("push", "-u", "origin", "main")

        # Configure repo with a named pipeline + path-scoped required_pipelines for web/**
        (self.repo / ".mcp-policy.json").write_text(
            json.dumps(
                {
                    "version": "1.0",
                    "pipelines": {
                        "web_check": {
                            "description": "Full web verification",
                            "stages": [
                                {
                                    "name": "web-ok",
                                    "binary": "python3",
                                    "args": ["-m", "py_compile", "app.py"],
                                }
                            ],
                        }
                    },
                    "required_pipelines": [
                        {
                            "id": "web-full",
                            "globs": ["web/**"],
                            "pipelines": ["web_check"],
                        }
                    ],
                },
                indent=2,
            ),
            encoding="utf-8",
        )
        subprocess.run(["git", "add", ".mcp-policy.json"], cwd=self.repo, check=True, capture_output=True)
        subprocess.run(["git", "commit", "-m", "chore: add policy"], cwd=self.repo, check=True, capture_output=True)
        subprocess.run(["git", "checkout", "-b", "feat/web-change"], cwd=self.repo, check=True, capture_output=True)

        (self.repo / "web").mkdir(exist_ok=True)
        (self.repo / "web" / "index.ts").write_text("export const x = 1;\n", encoding="utf-8")

        # Subset verify + compliance allows local git_commit (enforce_on defaults to push/PR/merge)
        fp_pre = compute_workspace_fingerprint(str(self.repo), self.ctx.runner)
        gs = QualityGateStore(state_dir=self.state_dir)
        gs.record(project_dir=str(self.repo), kind="verify", fingerprint=fp_pre["fingerprint"], passed=True, detail="subset")
        gs.record(project_dir=str(self.repo), kind="compliance", fingerprint=fp_pre["fingerprint"], passed=True, detail="ok")

        commit_res = self._invoke(
            "git_commit",
            {"project_dir": str(self.repo), "files": ["web/index.ts"], "subject": "feat(web): add index"},
        )
        self.assertTrue(commit_res["ok"], msg=str(commit_res))

        # Now on clean committed branch: git_push must be BLOCKED because web_check pipeline wasn't run
        push_blocked = self._invoke("git_push", {"project_dir": str(self.repo)})
        self.assertFalse(push_blocked["ok"])
        self.assertTrue(push_blocked["quality_gate_blocked"], msg=str(push_blocked))
        self.assertEqual(push_blocked["quality_gate"]["missing_pipelines"], ["web_check"])
        self.assertEqual(push_blocked["next_action"]["tool"], "verify_pipeline")
        self.assertEqual(push_blocked["next_action"]["args"]["pipeline"], "web_check")

        # Run the required verify_pipeline -> stamps pipeline:web_check -> gate now ready_to_push
        pipe_res = self._invoke(
            "verify_pipeline",
            {"project_dir": str(self.repo), "pipeline": "web_check", "initial_wait_sec": 5},
        )
        self.assertTrue(pipe_res["ok"], msg=str(pipe_res))
        self.assertEqual(pipe_res["status"], "done")

        fp_post = compute_workspace_fingerprint(str(self.repo), self.ctx.runner)
        gate_after, _ = ensure_quality_gate_for_write(
            str(self.repo),
            self.ctx,
            fp=fp_post,
            gate_store=gs,
            action="git_push",
        )
        self.assertTrue(gate_after["ready_to_push"], msg=str(gate_after))
        self.assertIn("web_check", gate_after["verified_pipelines"])
        self.assertEqual(gate_after["missing_pipelines"], [])

    def test_worktree_create_and_checkout_from_origin_main_do_not_track_protected_upstream(self) -> None:
        from codeleash.tools import worktree as worktree_tools

        worktree_tools.register(self.registry)

        # Set up a local bare remote 'origin' and push main
        bare = Path(self.tmp.name).resolve() / "origin_wt.git"
        subprocess.run(["git", "init", "--bare", str(bare)], check=True, capture_output=True)
        subprocess.run(["git", "remote", "add", "origin", str(bare)], cwd=self.repo, check=True, capture_output=True)
        subprocess.run(["git", "push", "-u", "origin", "main"], cwd=self.repo, check=True, capture_output=True)

        wt_res = self._invoke(
            "git_worktree_create",
            {
                "project_dir": str(self.repo),
                "name": "wt-no-track",
                "branch": "feat/wt-no-track",
                "create_branch": True,
                "start_point": "origin/main",
            },
        )
        self.assertTrue(wt_res["ok"], msg=str(wt_res))
        wt_merge = subprocess.run(
            ["git", "config", "--get", "branch.feat/wt-no-track.merge"],
            cwd=self.repo,
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(wt_merge.returncode, 0, msg=f"Unexpected upstream tracking: {wt_merge.stdout}")

        co_res = self._invoke(
            "git_checkout",
            {
                "project_dir": str(self.repo),
                "branch": "feat/co-no-track",
                "create": True,
                "start_point": "origin/main",
            },
        )
        self.assertTrue(co_res["ok"], msg=str(co_res))
        co_merge = subprocess.run(
            ["git", "config", "--get", "branch.feat/co-no-track.merge"],
            cwd=self.repo,
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(co_merge.returncode, 0, msg=f"Unexpected upstream tracking: {co_merge.stdout}")


if __name__ == "__main__":
    unittest.main()
