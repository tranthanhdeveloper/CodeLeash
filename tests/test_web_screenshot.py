"""Unit tests for the headless localhost web_screenshot tool."""

from __future__ import annotations

import base64
import io
import json
import os
import struct
import subprocess
import tempfile
import unittest
import zlib
from pathlib import Path
from unittest import mock

from codeleash.cli import build_registry
from codeleash.config import ServerConfig
from codeleash.profiles import TOOL_TOOLSETS, resolve_active_tools
from codeleash.protocol import MCPServer
from codeleash.tools import web_screenshot as ws_mod
from codeleash.tools.web_screenshot import resolve_viewport, validate_localhost_url


def _make_minimal_png(width: int = 2, height: int = 2) -> bytes:
    """Create a valid minimal RGBA PNG byte stream using pure stdlib zlib/struct."""

    def _chunk(tag: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(tag + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0)
    raw_rows = b"".join(b"\x00" + b"\x00\x00\x00\xff" * width for _ in range(height))
    idat = zlib.compress(raw_rows)
    return b"\x89PNG\r\n\x1a\n" + _chunk(b"IHDR", ihdr) + _chunk(b"IDAT", idat) + _chunk(b"IEND", b"")


def _u(scheme: str, rest: str) -> str:
    return f"{scheme}://{rest}"


class TestWebScreenshot(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(os.path.realpath(self.tmp.name))
        self.state_dir = self.root / "_state"
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.repo = self.root / "webapp"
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

    def _call_web_screenshot(self, arguments: dict) -> dict:
        self.out.seek(0)
        self.out.truncate(0)
        self.server.handle_message(
            {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "web_screenshot", "arguments": arguments}},
            threaded=False,
        )
        return json.loads(self.out.getvalue().strip())["result"]

    def test_localhost_url_guard_allows_local_and_blocks_external_hosts(self) -> None:
        for ok_url in (
            _u("http", "localhost:3000"),
            _u("http", "localhost:4321/guides/hanoi?lang=en"),
            _u("http", "127.0.0.1:8080/health"),
            _u("http", "[::1]:5173/"),
            _u("https", "localhost:8443/app"),
        ):
            self.assertEqual(validate_localhost_url(ok_url), ok_url)

        for bad_url in (
            _u("https", "example.com"),
            _u("http", "198.51.100.1/status"),
            _u("http", "localhost.example.test:3000"),
            _u("file", "/etc/hosts"),
            "javascript:void(0)",
            "data:text/html,<h1>hi</h1>",
            _u("http", "user:pass@localhost:3000/"),
            _u("http", "localhost:3000\\@evil.test"),
        ):
            with self.assertRaises(PermissionError, msg=f"Expected block for {bad_url}"):
                validate_localhost_url(bad_url)

        with self.assertRaises(ValueError):
            validate_localhost_url(_u("http", "localhost:3000/bad path"))
        with self.assertRaises(ValueError):
            validate_localhost_url(_u("http", "localhost:3000/del\x7f"))

    def test_viewport_presets_and_validation(self) -> None:
        self.assertEqual(resolve_viewport({}), (1440, 900, "desktop"))
        self.assertEqual(resolve_viewport({"viewport": "mobile"}), (390, 844, "mobile"))
        self.assertEqual(resolve_viewport({"viewport": "tablet"}), (768, 1024, "tablet"))
        self.assertEqual(resolve_viewport({"width": 1280, "height": 720}), (1280, 720, "desktop"))
        with self.assertRaises(ValueError):
            resolve_viewport({"viewport": "watch"})
        with self.assertRaises(ValueError):
            resolve_viewport({"width": 100})

    def test_toolset_and_profile_registration(self) -> None:
        self.assertEqual(TOOL_TOOLSETS.get("web_screenshot"), "node")
        all_names = list(self.registry._tools.keys())
        self.assertIn("web_screenshot", all_names)
        web_active = resolve_active_tools(all_names, profile="web", phase="execute")
        self.assertIn("web_screenshot", web_active)
        review_active = resolve_active_tools(all_names, profile="web", phase="review")
        self.assertIn("web_screenshot", review_active)
        minimal_active = resolve_active_tools(all_names, profile="minimal", phase="all")
        self.assertNotIn("web_screenshot", minimal_active)

    def test_playwright_capture_returns_image_block_and_diagnostics(self) -> None:
        (self.repo / "node_modules" / "playwright").mkdir(parents=True)
        png_bytes = _make_minimal_png(4, 3)

        def fake_run(cmd, *, cwd, env, capture_output, text, timeout, check):
            cfg = json.loads(env["CODELEASH_SCREENSHOT_CFG"])
            Path(cfg["outPath"]).write_bytes(png_bytes)
            stdout = json.dumps(
                {
                    "ok": True,
                    "title": "Vietnam Field Guide",
                    "final_url": cfg["url"],
                    "total_images": 2,
                    "broken_images": [{"src": "/missing.jpg", "alt": "Hero"}],
                    "console_errors": ["TypeError: undefined is not a function"],
                    "console_warnings": ["Deprecated API"],
                    "page_errors": ["Uncaught ReferenceError: x is not defined"],
                    "failed_requests": [{"url": _u("http", "localhost:4321/missing.jpg"), "status": 404, "type": "image"}],
                }
            )
            return mock.Mock(returncode=0, stdout=stdout, stderr="")

        with mock.patch.object(ws_mod.shutil, "which", return_value="/usr/local/bin/node"):
            with mock.patch.object(ws_mod.subprocess, "run", side_effect=fake_run):
                res = self._call_web_screenshot(
                    {
                        "url": _u("http", "localhost:4321/"),
                        "project_dir": str(self.repo),
                        "viewport": "mobile",
                        "full_page": True,
                        "color_scheme": "dark",
                    }
                )

        self.assertFalse(res.get("isError"), res)
        sc = res["structuredContent"]
        self.assertTrue(sc["ok"])
        self.assertEqual(sc["engine"], "playwright")
        self.assertEqual(sc["storage"], "managed_temp")
        self.assertEqual(sc["viewport"], {"preset": "mobile", "width": 390, "height": 844})
        self.assertEqual(sc["width"], 4)
        self.assertEqual(sc["height"], 3)
        self.assertEqual(len(sc["broken_images"]), 1)
        self.assertEqual(len(sc["console_errors"]), 1)
        self.assertEqual(len(sc["page_errors"]), 1)
        self.assertEqual(sc["failed_requests"][0]["status"], 404)

        image_blocks = [b for b in res["content"] if b.get("type") == "image"]
        self.assertEqual(len(image_blocks), 1)
        self.assertEqual(image_blocks[0]["mimeType"], "image/png")
        self.assertEqual(base64.b64decode(image_blocks[0]["data"]), png_bytes)

    def test_chrome_headless_fallback_when_playwright_absent(self) -> None:
        png_bytes = _make_minimal_png(6, 4)
        captured_cmds: list[list[str]] = []

        def fake_run(cmd, *, cwd, env, capture_output, text, timeout, check):
            captured_cmds.append(list(cmd))
            for arg in cmd:
                if arg.startswith("--screenshot="):
                    Path(arg.split("=", 1)[1]).write_bytes(png_bytes)
            return mock.Mock(returncode=0, stdout="", stderr="")

        with mock.patch.object(
            ws_mod,
            "_find_chrome_binary",
            return_value="/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
        ):
            with mock.patch.object(ws_mod.subprocess, "run", side_effect=fake_run):
                res = self._call_web_screenshot(
                    {
                        "url": _u("http", "127.0.0.1:3000/dashboard"),
                        "color_scheme": "dark",
                    }
                )

        self.assertFalse(res.get("isError"), res)
        sc = res["structuredContent"]
        self.assertTrue(sc["ok"])
        self.assertEqual(sc["engine"], "chrome_headless")
        self.assertIn("--force-dark-mode", captured_cmds[0])
        self.assertIn("--window-size=1440,900", captured_cmds[0])
        self.assertTrue(any(arg.startswith("--host-resolver-rules=") for arg in captured_cmds[0]))
        image_blocks = [b for b in res["content"] if b.get("type") == "image"]
        self.assertEqual(len(image_blocks), 1)

    def test_playwright_launch_failure_falls_back_to_chrome(self) -> None:
        (self.repo / "node_modules" / "playwright").mkdir(parents=True)
        png_bytes = _make_minimal_png(4, 4)
        calls: list[list[str]] = []

        def fake_run(cmd, *, cwd, env, capture_output, text, timeout, check):
            calls.append(list(cmd))
            if cmd[0].endswith("node"):
                return mock.Mock(returncode=3, stdout="", stderr="PLAYWRIGHT_LAUNCH_FAILED: Executable doesn't exist")
            for arg in cmd:
                if arg.startswith("--screenshot="):
                    Path(arg.split("=", 1)[1]).write_bytes(png_bytes)
            return mock.Mock(returncode=0, stdout="", stderr="")

        with mock.patch.object(ws_mod.shutil, "which", return_value="/usr/local/bin/node"):
            with mock.patch.object(
                ws_mod,
                "_find_chrome_binary",
                return_value="/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
            ):
                with mock.patch.object(ws_mod.subprocess, "run", side_effect=fake_run):
                    res = self._call_web_screenshot(
                        {"url": _u("http", "localhost:3000/"), "project_dir": str(self.repo)}
                    )

        self.assertFalse(res.get("isError"), res)
        self.assertEqual(len(calls), 2)
        self.assertEqual(res["structuredContent"]["engine"], "chrome_headless")

    def test_subprocess_timeout_returns_structured_error_and_cleans_partial_file(self) -> None:
        def fake_timeout(cmd, *, cwd, env, capture_output, text, timeout, check):
            for arg in cmd:
                if arg.startswith("--screenshot="):
                    Path(arg.split("=", 1)[1]).write_bytes(b"partial")
            raise subprocess.TimeoutExpired(cmd=cmd, timeout=timeout)

        with mock.patch.object(
            ws_mod,
            "_find_chrome_binary",
            return_value="/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
        ):
            with mock.patch.object(ws_mod.subprocess, "run", side_effect=fake_timeout):
                res = self._call_web_screenshot({"url": _u("http", "localhost:3000/slow"), "timeout_sec": 5})

        sc = res["structuredContent"]
        self.assertFalse(sc["ok"])
        self.assertIn("timed out", sc["error"])
        shots_dir = self.state_dir / "tmp" / "screenshots"
        self.assertEqual(list(shots_dir.glob("*.png")), [])

    def test_returns_clear_error_when_no_browser_available(self) -> None:
        with mock.patch.object(ws_mod, "_find_chrome_binary", return_value=None):
            res = self._call_web_screenshot({"url": _u("http", "localhost:3000")})
        sc = res["structuredContent"]
        self.assertFalse(sc["ok"])
        self.assertIn("Playwright", sc["error"])
        self.assertIn("Chrome", sc["error"])


if __name__ == "__main__":
    unittest.main()
