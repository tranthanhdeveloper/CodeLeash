"""Tests for RootGuard allowlist, symlink escape, .env/binary blocking, flag injection, and redaction."""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path

from local_dev_mcp.config import RootGuard, ServerConfig, assert_safe_value, redact_secrets
from local_dev_mcp.registry import ToolContext
from local_dev_mcp.runner import CommandRunner
from local_dev_mcp.services import ServiceManager
from local_dev_mcp.tools.docker import _require_compose_dir
from local_dev_mcp.tools.workspace import ALLOWED_VERIFIERS, _handle_read_file
from local_dev_mcp.tools.xcode import _runtime_version_key


class TestRootGuard(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self.allowed = self.base / "approved"
        self.outside = self.base / "outside"
        self.allowed.mkdir()
        self.outside.mkdir()
        (self.allowed / "app.ts").write_text("console.log('ok')\n", encoding="utf-8")
        (self.allowed / ".env").write_text("APP_ENV=local\n", encoding="utf-8")
        (self.allowed / "bin.dat").write_bytes(b"\x00\x01\x02binary")
        (self.outside / "notes.txt").write_text("outside\n", encoding="utf-8")
        (self.outside / "compose.yml").write_text("services: {}\n", encoding="utf-8")

        self.cfg = ServerConfig(allowed_roots=[os.path.realpath(self.allowed)])
        self.guard = RootGuard(self.cfg)
        self.ctx = ToolContext(
            config=self.cfg,
            guard=self.guard,
            runner=CommandRunner(self.cfg),
            services=ServiceManager(self.cfg),
        )

    def tearDown(self) -> None:
        self.ctx.services.stop_all()
        self.tmp.cleanup()

    def test_fail_closed_when_no_roots(self) -> None:
        empty_guard = RootGuard(ServerConfig(allowed_roots=[]))
        with self.assertRaises(PermissionError):
            empty_guard.resolve_dir(str(self.allowed))

    def test_allows_subdir_and_blocks_outside(self) -> None:
        sub = self.allowed / "src"
        sub.mkdir()
        self.assertEqual(self.guard.resolve_dir(str(sub)), os.path.realpath(sub))
        with self.assertRaises(PermissionError):
            self.guard.resolve_dir(str(self.outside))

    def test_blocks_symlink_escape(self) -> None:
        link = self.allowed / "escape_link"
        os.symlink(self.outside, link)
        with self.assertRaises(PermissionError):
            self.guard.resolve_dir(str(link))

    def test_blocks_dotenv_and_binary_read(self) -> None:
        self.assertTrue(self.guard.resolve_file("app.ts", base_dir=str(self.allowed)).endswith("app.ts"))
        with self.assertRaises(PermissionError):
            self.guard.resolve_file(".env", base_dir=str(self.allowed))
        with self.assertRaises(ValueError):
            _handle_read_file({"project_dir": str(self.allowed), "file_path": "bin.dat"}, self.ctx)

    def test_blocks_compose_file_escape(self) -> None:
        with self.assertRaises(PermissionError):
            _require_compose_dir(self.ctx, str(self.allowed), "../outside/compose.yml")

    def test_blocks_flag_injection(self) -> None:
        with self.assertRaises(ValueError):
            assert_safe_value("--privileged", "scheme")
        with self.assertRaises(ValueError):
            assert_safe_value("foo\nbar", "tag")
        self.assertEqual(assert_safe_value("LumaWake", "scheme"), "LumaWake")

    def test_run_verify_does_not_allow_docker_compose_bypass(self) -> None:
        self.assertNotIn("compose", ALLOWED_VERIFIERS["docker"])

    def test_runtime_version_numeric_sort(self) -> None:
        self.assertGreater(_runtime_version_key("iOS 18 2"), _runtime_version_key("iOS 9 3"))
        self.assertGreater(_runtime_version_key("iOS 26 0"), _runtime_version_key("iOS 18 5"))

    def test_validate_args_blocks_path_escape(self) -> None:
        cwd = os.path.realpath(self.allowed)
        self.assertEqual(self.guard.validate_args(["--watch", "app.ts"], cwd), ["--watch", "app.ts"])
        with self.assertRaises(PermissionError):
            self.guard.validate_args(["../outside/notes.txt"], cwd)
        with self.assertRaises(PermissionError):
            self.guard.validate_args([f"--config={self.outside}/notes.txt"], cwd)

    def test_redaction_masks_bearer_and_kv(self) -> None:
        dummy_bearer = "Bearer " + ("a" * 24)
        dummy_kv = "API_KEY=" + ("b" * 16)
        redacted = redact_secrets(f"{dummy_bearer} {dummy_kv}")
        self.assertNotIn("a" * 24, redacted)
        self.assertNotIn("b" * 16, redacted)
        self.assertIn("[REDACTED]", redacted)


if __name__ == "__main__":
    unittest.main()
