"""Tests for cross-platform onboarding (--setup), headless CI gate (--ci-check), and Linux init-config."""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

from codeleash import cli
from codeleash.onboarding import (
    SUPPORTED_CLIENTS,
    generate_client_setup,
    render_ci_check_text,
    render_setup_text,
    run_ci_check,
)


class OnboardingAndCITests(unittest.TestCase):
    def test_generate_client_setup_all_defaults_to_auto_profile(self) -> None:
        payload = generate_client_setup("all", binary_path="/usr/local/bin/codeleash-mcp")
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["profile"], "auto")
        self.assertEqual(payload["args"], ["--profile", "auto"])
        names = [c["client"] for c in payload["clients"]]
        self.assertEqual(tuple(names), SUPPORTED_CLIENTS)

        for item in payload["clients"]:
            if item["snippet_format"] == "json":
                parsed = json.loads(item["snippet"])
                self.assertTrue("mcpServers" in parsed or "servers" in parsed)
            else:
                self.assertIn("[mcp_servers.codeleash]", item["snippet"])
                self.assertIn("--profile", item["snippet"])

        rendered = render_setup_text(payload)
        self.assertIn("Claude Code", rendered)
        self.assertIn("OpenAI Codex CLI", rendered)
        self.assertIn("--profile auto", rendered)

    def test_generate_client_setup_with_custom_profile_and_roots(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            payload = generate_client_setup(
                "claude-code",
                binary_path="/tmp/codeleash-mcp",
                profile="web",
                roots=[td],
            )
            self.assertEqual(len(payload["clients"]), 1)
            client_cfg = payload["clients"][0]
            self.assertIn("claude mcp add codeleash --", client_cfg["cli_command"])
            self.assertIn("--profile web", client_cfg["cli_command"])
            self.assertIn("--root", client_cfg["cli_command"])

    def test_generate_client_setup_rejects_invalid_client(self) -> None:
        with self.assertRaises(ValueError):
            generate_client_setup("unknown-ide")

    def test_run_ci_check_passes_on_clean_repo(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "app.py").write_text("def greet(name: str) -> str:\n    return f'hi {name}'\n", encoding="utf-8")
            report, code = run_ci_check(td)
            self.assertEqual(code, 0)
            self.assertTrue(report["ok"])
            self.assertEqual(report["files_checked"], 1)
            self.assertEqual(report["error_count"], 0)
            text = render_ci_check_text(report)
            self.assertIn("[CodeLeash CI] PASS", text)

    def test_run_ci_check_fails_on_syntax_or_policy_violation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "broken.py").write_text("def broken(:\n    pass\n", encoding="utf-8")
            report, code = run_ci_check(td)
            self.assertEqual(code, 1)
            self.assertFalse(report["ok"])
            self.assertGreaterEqual(report["error_count"], 1)
            text = render_ci_check_text(report)
            self.assertIn("[CodeLeash CI] FAIL", text)
            self.assertIn("syntax-error", text)

    def test_run_ci_check_nonexistent_dir_returns_1(self) -> None:
        report, code = run_ci_check("/nonexistent/codeleash/ci/dir")
        self.assertEqual(code, 1)
        self.assertFalse(report["ok"])
        self.assertIn("does not exist", report["error"])

    def test_cli_setup_and_ci_check_json_modes(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli.main(["--setup", "cursor", "--json"])
        self.assertEqual(rc, 0)
        parsed = json.loads(buf.getvalue())
        self.assertEqual(parsed["profile"], "auto")
        self.assertEqual(parsed["clients"][0]["client"], "cursor")

        with tempfile.TemporaryDirectory() as td:
            (Path(td) / "ok.py").write_text("x = 1\n", encoding="utf-8")
            buf2 = io.StringIO()
            with redirect_stdout(buf2):
                rc2 = cli.main(["--ci-check", td, "--json"])
            self.assertEqual(rc2, 0)
            parsed2 = json.loads(buf2.getvalue())
            self.assertTrue(parsed2["ok"])
            self.assertEqual(parsed2["files_checked"], 1)

    def test_init_config_is_platform_aware(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            linux_cfg = Path(td) / "linux_config.json"
            with mock.patch("codeleash.cli.sys.platform", "linux"):
                rc = cli._cmd_init_config(str(linux_cfg), [td])
            self.assertEqual(rc, 0)
            data = json.loads(linux_cfg.read_text(encoding="utf-8"))
            self.assertIsNone(data["developer_dir"])
            self.assertEqual(data["agent_mode"], "off")

            mac_cfg = Path(td) / "mac_config.json"
            with mock.patch("codeleash.cli.sys.platform", "darwin"):
                rc2 = cli._cmd_init_config(str(mac_cfg), [td])
            self.assertEqual(rc2, 0)
            data2 = json.loads(mac_cfg.read_text(encoding="utf-8"))
            self.assertEqual(data2["developer_dir"], "/Applications/Xcode.app/Contents/Developer")
            self.assertEqual(data2["agent_mode"], "auto")


if __name__ == "__main__":
    unittest.main()
