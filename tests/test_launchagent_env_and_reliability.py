"""Unit tests for LaunchAgent runtime env, Gradle module tasks, job_start error handling, and async git_push."""

from __future__ import annotations

import io
import json
import os
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from codeleash import config as cfg_mod
from codeleash.agent import AGENT_ALLOWED_BINARIES
from codeleash.cli import build_registry
from codeleash.config import (
    ServerConfig,
    build_macos_path,
    build_runtime_env,
    build_runtime_env_overrides,
    detect_java_home,
    detect_ssl_cert_file,
)
from codeleash.protocol import MCPServer
from codeleash.stacks import is_allowed_gradle_task, is_allowed_stack_subcommand, validate_stack_command_args


def _git(cwd: Path, *args: str) -> str:
    res = subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        capture_output=True,
        text=True,
        check=True,
    )
    return res.stdout.strip()


class TestLaunchAgentEnvAndReliability(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(os.path.realpath(self.tmp.name))
        self.state_dir = self.root / "_state"
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.repo = self.root / "repo"
        self.repo.mkdir()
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

    def test_runtime_env_detects_ssl_cert_and_java_home(self) -> None:
        fake_cert = self.root / "cert.pem"
        fake_cert.write_text("dummy-ca", encoding="utf-8")
        fake_jdk = self.root / "jdk" / "Contents" / "Home"
        (fake_jdk / "bin").mkdir(parents=True)

        with mock.patch.dict(os.environ, {"SSL_CERT_FILE": str(fake_cert), "JAVA_HOME": str(fake_jdk)}, clear=False):
            self.assertEqual(detect_ssl_cert_file(), str(fake_cert))
            self.assertEqual(detect_java_home(force_refresh=True), str(fake_jdk))
            overrides = build_runtime_env_overrides()
            self.assertEqual(overrides["SSL_CERT_FILE"], str(fake_cert))
            self.assertEqual(overrides["JAVA_HOME"], str(fake_jdk))

            path_str = build_macos_path()
            self.assertIn(str(fake_jdk / "bin"), path_str.split(os.pathsep))

            env = build_runtime_env(self.cfg, extra_env={"CUSTOM_FLAG": "1"})
            self.assertEqual(env["SSL_CERT_FILE"], str(fake_cert))
            self.assertEqual(env["JAVA_HOME"], str(fake_jdk))
            self.assertEqual(env["CUSTOM_FLAG"], "1")

    def test_ssl_cert_falls_back_to_macos_bundle_when_unset(self) -> None:
        fake_macos_cert = self.root / "etc_cert.pem"
        fake_macos_cert.write_text("ca", encoding="utf-8")
        with mock.patch.object(cfg_mod, "_MACOS_SSL_CERT_FILE", str(fake_macos_cert)):
            with mock.patch.dict(os.environ, {"SSL_CERT_FILE": ""}, clear=False):
                self.assertEqual(detect_ssl_cert_file(), str(fake_macos_cert))

    def test_module_scoped_gradle_tasks_allowed_and_unsafe_blocked(self) -> None:
        allowed_subs = ["test", "check", "build", "compileJava", "clean", "spotlessCheck", "ktlintCheck", "detekt"]
        for good in (
            ":shared:testDebugUnitTest",
            ":app:core:compileDebugKotlin",
            ":shared:check",
            ":feature-auth:spotlessCheck",
            "testDebugUnitTest",
            "ktlintCheck",
        ):
            self.assertTrue(is_allowed_gradle_task(good, allowed_subs), f"Expected allowed: {good}")
            self.assertTrue(is_allowed_stack_subcommand("./gradlew", good, allowed_subs))
            validate_stack_command_args("./gradlew", [good], allowed_subs)

        for bad in (
            ":shared:publish",
            ":shared:buildAndPublish",
            "cleanDeploy",
            ":app:deployProd",
            "uploadArchives",
            ":shared:execCommand",
            "--init-script=evil.gradle",
            "-I",
        ):
            self.assertFalse(is_allowed_gradle_task(bad, allowed_subs), f"Expected blocked: {bad}")
            with self.assertRaises(PermissionError):
                validate_stack_command_args("./gradlew", [bad], allowed_subs)

    def test_agent_allowed_binaries_includes_jvm_and_dotnet_wrappers(self) -> None:
        for exe in ("gradle", "gradlew", "mvn", "mvnw", "javac", "dotnet"):
            self.assertIn(exe, AGENT_ALLOWED_BINARIES)

    def test_job_start_handles_missing_job_id_error_without_keyerror(self) -> None:
        gradlew = self.repo / "gradlew"
        gradlew.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        gradlew.chmod(gradlew.stat().st_mode | stat.S_IEXEC)

        with mock.patch.object(
            self.server.jobs,
            "start",
            return_value={
                "ok": False,
                "error": "Binary 'gradlew' is not permitted by agent.",
                "http_status": 403,
            },
        ):
            res = self._call_tool(
                "job_start",
                {
                    "project_dir": str(self.repo),
                    "binary": "./gradlew",
                    "args": [":shared:testDebugUnitTest"],
                },
            )
        sc = res["structuredContent"]
        self.assertFalse(sc["ok"])
        self.assertNotIn("KeyError", sc["error"])
        self.assertEqual(sc["http_status"], 403)
        self.assertIn("not permitted by agent", sc["error"])
        self.assertIn("hint", sc)

    def test_git_push_auto_promotes_long_pre_push_hook_to_async_job(self) -> None:
        bare = self.root / "origin.git"
        bare.mkdir()
        _git(bare, "init", "--bare")
        _git(self.repo, "init", "-b", "main")
        _git(self.repo, "config", "user.email", "test@local.dev")
        _git(self.repo, "config", "user.name", "Test User")
        (self.repo / "README.md").write_text("hi\n", encoding="utf-8")
        _git(self.repo, "add", "README.md")
        _git(self.repo, "commit", "-m", "init")
        _git(self.repo, "remote", "add", "origin", str(bare))
        _git(self.repo, "push", "-u", "origin", "main")
        _git(self.repo, "checkout", "-b", "feat/slow-hook")
        (self.repo / "a.txt").write_text("1\n", encoding="utf-8")
        _git(self.repo, "add", "a.txt")
        _git(self.repo, "commit", "-m", "feat: slow hook")

        hook = self.repo / ".git" / "hooks" / "pre-push"
        hook.write_text("#!/bin/sh\nsleep 1.5\nexit 0\n", encoding="utf-8")
        hook.chmod(hook.stat().st_mode | stat.S_IEXEC)

        res = self._call_tool(
            "git_push",
            {
                "project_dir": str(self.repo),
                "skip_quality_gate": True,
                "initial_wait_sec": 0,
            },
        )
        sc = res["structuredContent"]
        self.assertTrue(sc["ok"], sc)
        self.assertTrue(sc["async_promoted"])
        self.assertEqual(sc["status"], "running")
        self.assertTrue(sc["job_id"].startswith("job_"))
        self.assertEqual(sc["next_action"]["tool"], "job_status")

        polled = self._call_tool("job_status", {"job_id": sc["job_id"], "wait_sec": 10})
        psc = polled["structuredContent"]
        self.assertTrue(psc["ok"], psc)
        self.assertEqual(psc["status"], "done")
        self.assertIn("feat/slow-hook", _git(bare, "branch"))

    def test_git_push_attaches_ssh_hint_on_https_auth_error(self) -> None:
        _git(self.repo, "init", "-b", "main")
        _git(self.repo, "config", "user.email", "test@local.dev")
        _git(self.repo, "config", "user.name", "Test User")
        (self.repo / "README.md").write_text("hi\n", encoding="utf-8")
        _git(self.repo, "add", "README.md")
        _git(self.repo, "commit", "-m", "init")
        _git(self.repo, "remote", "add", "origin", "https://github.com/example/demo.git")
        _git(self.repo, "checkout", "-b", "feat/https-fail")

        with mock.patch.object(
            self.server.jobs,
            "start",
            return_value={
                "ok": False,
                "status": "failed",
                "exit_code": 128,
                "job_id": "job_fake_1234",
                "tail": "fatal: could not read Username for 'https://github.com': Device not configured",
            },
        ):
            res = self._call_tool(
                "git_push",
                {
                    "project_dir": str(self.repo),
                    "skip_quality_gate": True,
                    "allow_merged_pr_branch": True,
                },
            )
        sc = res["structuredContent"]
        self.assertFalse(sc["ok"])
        self.assertIn("auth_hint", sc)
        self.assertEqual(sc["suggested_ssh_url"], "git@github.com:example/demo.git")
        self.assertEqual(sc["next_action"]["tool"], "git_remote")
        self.assertEqual(sc["next_action"]["args"]["url"], "git@github.com:example/demo.git")


if __name__ == "__main__":
    unittest.main()
