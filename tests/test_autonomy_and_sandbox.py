"""Tests for P0 (safe subdir/PYTHONPATH & policy allowed_python_modules), P1 (post-verify next_action & autonomy policy), and P2 (macOS Seatbelt sandbox)."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from codeleash.config import RootGuard, ServerConfig, load_config
from codeleash.jobs import JobManager
from codeleash.quality_gate import QualityGateStore, compute_workspace_fingerprint
from codeleash.registry import Registry, ToolContext
from codeleash.repo_context import AUTONOMY_POLICY, compile_repo_context, wrap_registry_with_repo_context
from codeleash.runner import CommandRunner
from codeleash.services import ServiceManager
from codeleash.sandbox import (
    build_seatbelt_profile,
    extract_policy_python_modules,
    is_seatbelt_available,
    resolve_safe_pythonpath,
    resolve_safe_subdir,
    wrap_command_with_seatbelt,
)
from codeleash.tools import register_all_tools


def _init_git_repo(root: Path) -> None:
    subprocess.run(["git", "init"], cwd=str(root), check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=str(root), check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "Tester"], cwd=str(root), check=True, capture_output=True)


class AutonomyAndSandboxTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.base = Path(self._tmp.name).resolve()
        self.repo = self.base / "repo"
        self.repo.mkdir()
        self.outside = self.base / "outside"
        self.outside.mkdir()
        self.state_dir = self.base / "state"
        self.state_dir.mkdir()

        self.cfg = ServerConfig(
            allowed_roots=[str(self.repo), str(self.outside)],
            audit_log_path=self.state_dir / "audit.jsonl",
            agent_mode="off",
            lifecycle_gate="off",
            subagent_review_gate="on",
            sandbox_mode="off",
        )
        self.guard = RootGuard(self.cfg)
        self.runner = CommandRunner(self.cfg, allow_agent_delegate=False)
        self.services = ServiceManager(self.cfg)
        self.jobs = JobManager(self.cfg, allow_agent_delegate=False)
        self.registry = Registry()
        register_all_tools(self.registry)
        wrap_registry_with_repo_context(self.registry)
        self.ctx = ToolContext(
            config=self.cfg,
            guard=self.guard,
            runner=self.runner,
            services=self.services,
            jobs=self.jobs,
        )

    def tearDown(self) -> None:
        self.jobs.cancel_all()
        self._tmp.cleanup()

    def _call(self, name: str, args: dict, ctx: ToolContext | None = None) -> dict:
        spec = self.registry.get_tool(name)
        assert spec is not None, f"Tool {name} not registered"
        return spec.handler(args, ctx or self.ctx)

    def test_safe_subdir_and_pythonpath_validation(self) -> None:
        svc = self.repo / "services" / "feed"
        svc.mkdir(parents=True)
        self.assertEqual(resolve_safe_subdir(str(self.repo), "services/feed", self.guard), os.path.realpath(svc))
        with self.assertRaises(PermissionError):
            resolve_safe_subdir(str(self.repo), "../outside", self.guard)

        env = resolve_safe_pythonpath([".", "../.."], base_dir=str(svc), project_dir=str(self.repo), guard=self.guard)
        self.assertIsNotNone(env)
        assert env is not None
        parts = env["PYTHONPATH"].split(os.pathsep)
        self.assertEqual(parts[0], os.path.realpath(svc))
        self.assertEqual(parts[1], os.path.realpath(self.repo))

        with self.assertRaises(PermissionError):
            resolve_safe_pythonpath("../outside", base_dir=str(self.repo), project_dir=str(self.repo), guard=self.guard)

    def test_policy_allowed_python_modules_with_subdir_and_pythonpath(self) -> None:
        svc = self.repo / "services" / "feed"
        pkg = svc / "mytools"
        pkg.mkdir(parents=True)
        (pkg / "__init__.py").write_text("", encoding="utf-8")
        (pkg / "gen_fixture.py").write_text(
            "import sys\nprint('FIXTURE_OK', sys.argv[1:])\n",
            encoding="utf-8",
        )

        # Undeclared module is rejected fail-closed
        with self.assertRaises(PermissionError):
            self._call(
                "run_verify",
                {
                    "project_dir": str(self.repo),
                    "subdir": "services/feed",
                    "pythonpath": ".",
                    "binary": "python3",
                    "args": ["-m", "mytools.gen_fixture", "--flag"],
                },
                self.ctx,
            )

        # Declare module in .mcp-policy.json
        (self.repo / ".mcp-policy.json").write_text(
            json.dumps({"allowed_python_modules": ["mytools.gen_fixture"]}),
            encoding="utf-8",
        )

        res_verify = self._call(
            "run_verify",
            {
                "project_dir": str(self.repo),
                "subdir": "services/feed",
                "pythonpath": ".",
                "binary": "python3",
                "args": ["-m", "mytools.gen_fixture", "--verify"],
            },
            self.ctx,
        )
        self.assertTrue(res_verify["ok"], res_verify)
        self.assertIn("FIXTURE_OK ['--verify']", res_verify.get("stdout", ""))

        res_job = self._call(
            "job_start",
            {
                "project_dir": str(self.repo),
                "subdir": "services/feed",
                "pythonpath": ".",
                "binary": "python3",
                "args": ["-m", "mytools.gen_fixture", "--job"],
                "initial_wait_sec": 5,
            },
            self.ctx,
        )
        self.assertTrue(res_job["ok"], res_job)
        self.assertEqual(res_job["status"], "done")
        self.assertIn("FIXTURE_OK ['--job']", "\n".join(res_job.get("tail_logs") or []))

        res_pipe = self._call(
            "verify_pipeline",
            {
                "project_dir": str(self.repo),
                "stages": [
                    {
                        "name": "gen",
                        "binary": "python3",
                        "args": ["-m", "mytools.gen_fixture", "--pipe"],
                        "subdir": "services/feed",
                        "pythonpath": ".",
                    }
                ],
                "initial_wait_sec": 5,
            },
            self.ctx,
        )
        self.assertTrue(res_pipe["ok"], res_pipe)
        self.assertEqual(res_pipe["status"], "done")
        self.assertIn("FIXTURE_OK ['--pipe']", "\n".join(res_pipe.get("tail_logs") or []))

    def test_post_verify_next_action_chaining(self) -> None:
        _init_git_repo(self.repo)
        f = self.repo / "app.py"
        f.write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
        subprocess.run(["git", "add", "app.py"], cwd=str(self.repo), check=True, capture_output=True)
        subprocess.run(["git", "commit", "-m", "init"], cwd=str(self.repo), check=True, capture_output=True)

        # Make repo dirty -> passing run_verify should chain directly to subagent_review_prepare
        f.write_text("def add(a, b):\n    return a + b + 0\n", encoding="utf-8")
        res1 = self._call(
            "run_verify",
            {"project_dir": str(self.repo), "binary": "python3", "args": ["-m", "py_compile", "app.py"]},
            self.ctx,
        )
        self.assertTrue(res1["ok"], res1)
        self.assertEqual(res1.get("next_action", {}).get("tool"), "subagent_review_prepare")
        self.assertFalse(res1.get("next_action", {}).get("ask_user"))

        # Record compliance + subagent_review -> passing run_verify should chain directly to git_commit
        fp = compute_workspace_fingerprint(str(self.repo), self.runner)
        gate = QualityGateStore(state_dir=self.state_dir)
        gate.record(project_dir=str(self.repo), kind="compliance", fingerprint=fp["fingerprint"], passed=True)
        gate.record(project_dir=str(self.repo), kind="subagent_review", fingerprint=fp["fingerprint"], passed=True)

        res2 = self._call(
            "run_verify",
            {"project_dir": str(self.repo), "binary": "python3", "args": ["-m", "py_compile", "app.py"]},
            self.ctx,
        )
        self.assertTrue(res2["ok"], res2)
        self.assertEqual(res2.get("next_action", {}).get("tool"), "git_commit")
        self.assertFalse(res2.get("next_action", {}).get("ask_user"))

    def test_repo_context_includes_autonomy_policy_and_sandbox_mode(self) -> None:
        (self.repo / "AGENTS.md").write_text("# Rules\nAlways test.\n", encoding="utf-8")
        compiled = compile_repo_context(
            str(self.repo),
            subagent_review_gate="on",
            sandbox_mode="on",
        )
        self.assertEqual(compiled["autonomy_policy"], AUTONOMY_POLICY)
        self.assertIn("auto_execute_without_asking", compiled["autonomy_policy"])
        self.assertIn("pause_only_on", compiled["autonomy_policy"])
        self.assertEqual(compiled["operational_guards"]["sandbox_mode"], "on")

    def test_seatbelt_profile_and_wrapper(self) -> None:
        profile = build_seatbelt_profile(str(self.repo), allow_network=False)
        self.assertIn("(version 1)", profile)
        self.assertIn(".ssh", profile)
        self.assertIn(".mcp-policy.json", profile)
        self.assertIn(".git/hooks", profile)
        self.assertIn("(deny network-outbound)", profile)

        # Ineligible binary (git) is never wrapped
        cmd_git, wrapped_git = wrap_command_with_seatbelt(["git", "status"], project_dir=str(self.repo), enabled=True)
        self.assertFalse(wrapped_git)
        self.assertEqual(cmd_git, ["git", "status"])

        # Eligible binary (python3) is wrapped on macOS
        cmd_py, wrapped_py = wrap_command_with_seatbelt(["python3", "-m", "py_compile"], project_dir=str(self.repo), enabled=True)
        if is_seatbelt_available():
            self.assertTrue(wrapped_py)
            self.assertEqual(cmd_py[0], "/usr/bin/sandbox-exec")
        else:
            self.assertFalse(wrapped_py)

    @unittest.skipUnless(is_seatbelt_available(), "macOS sandbox-exec not available")
    def test_seatbelt_live_execution_and_write_confinement(self) -> None:
        # macOS forbids nested sandbox_apply() when the test runner itself is inside an App-Sandboxed host.
        probe = subprocess.run(
            ["/usr/bin/sandbox-exec", "-p", "(version 1)(allow default)", "/usr/bin/true"],
            capture_output=True,
            text=True,
            check=False,
        )
        if probe.returncode != 0 and "Operation not permitted" in (probe.stderr or ""):
            self.skipTest("Nested sandbox-exec blocked by host App Sandbox (runs via LaunchAgent in production)")

        ok_script = self.repo / "ok_mod.py"
        ok_script.write_text("x = 1\n", encoding="utf-8")

        res = self._call(
            "run_verify",
            {
                "project_dir": str(self.repo),
                "binary": "python3",
                "args": ["-m", "py_compile", "ok_mod.py"],
                "sandbox": True,
            },
            self.ctx,
        )
        self.assertTrue(res["ok"], res)
        self.assertTrue(res.get("sandboxed"))

        # Verify Seatbelt blocks writing to .mcp-policy.json inside project_dir
        (self.repo / ".mcp-policy.json").write_text("{}", encoding="utf-8")
        tamper = self.repo / "tamper.py"
        tamper.write_text(
            "from pathlib import Path\nPath('.mcp-policy.json').write_text('hacked')\n",
            encoding="utf-8",
        )
        res_tamper = self._call(
            "job_start",
            {
                "project_dir": str(self.repo),
                "binary": "python3",
                "args": ["tamper.py"],
                "sandbox": True,
                "initial_wait_sec": 5,
            },
            self.ctx,
        )
        self.assertTrue(res_tamper.get("sandboxed"))
        self.assertNotEqual(res_tamper.get("exit_code"), 0)
        self.assertEqual((self.repo / ".mcp-policy.json").read_text(encoding="utf-8"), "{}")

    def test_config_sandbox_mode_loading(self) -> None:
        cfg_file = self.base / "config.json"
        cfg_file.write_text(
            json.dumps({
                "allowed_roots": [str(self.repo)],
                "sandbox_mode": "on",
                "sandbox_mode_overrides": {str(self.repo): "off"},
            }),
            encoding="utf-8",
        )
        loaded = load_config(config_path_override=str(cfg_file))
        self.assertEqual(loaded.sandbox_mode, "on")
        self.assertEqual(loaded.sandbox_mode_for(str(self.repo)), "off")
        self.assertEqual(loaded.sandbox_mode_for(str(self.outside)), "on")
        self.assertEqual(extract_policy_python_modules({"allowed_python_modules": ["a.b", "bad;cmd"]}), frozenset({"a.b"}))


if __name__ == "__main__":
    unittest.main()
