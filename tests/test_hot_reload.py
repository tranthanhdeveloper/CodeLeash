"""Unit tests for atomic hot reload, MCP list_changed notifications, config reload, syntax guard, and watcher."""

from __future__ import annotations

import io
import json
import os
import tempfile
import threading
import time
import unittest
from pathlib import Path

from local_dev_mcp.cli import build_registry
from local_dev_mcp.config import ServerConfig, load_config
from local_dev_mcp.protocol import MCPServer
from local_dev_mcp.reloader import HotReloadWatcher, preflight_syntax_check


class TestHotReload(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(os.path.realpath(self.tmp.name))
        self.state_dir = self.root / "_state"
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.proj_a = self.root / "proj_a"
        self.proj_b = self.root / "proj_b"
        self.proj_a.mkdir()
        self.proj_b.mkdir()
        self.cfg_file = self.root / "config.json"
        self.cfg_file.write_text(
            json.dumps({"allowed_roots": [str(self.proj_a)], "audit_log_path": str(self.state_dir / "audit.jsonl")}),
            encoding="utf-8",
        )
        self.cfg = load_config(config_path_override=str(self.cfg_file))
        self.registry = build_registry()
        self.out = io.StringIO()
        self.server = MCPServer(self.cfg, self.registry, stdout=self.out)

    def tearDown(self) -> None:
        self.server.shutdown()
        self.tmp.cleanup()

    def _read_messages(self) -> list[dict]:
        raw = [ln for ln in self.out.getvalue().splitlines() if ln.strip()]
        self.out.seek(0)
        self.out.truncate(0)
        return [json.loads(ln) for ln in raw]

    def test_initialize_advertises_list_changed_capabilities(self) -> None:
        self.server.handle_message(
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-11-25"}},
            threaded=False,
        )
        msgs = self._read_messages()
        caps = msgs[0]["result"]["capabilities"]
        self.assertTrue(caps["tools"]["listChanged"])
        self.assertTrue(caps["resources"]["listChanged"])
        self.assertTrue(caps["prompts"]["listChanged"])

    def test_reload_server_tool_reloads_code_and_config_and_notifies_client(self) -> None:
        # Add proj_b to config.json on disk while server is running
        self.cfg_file.write_text(
            json.dumps(
                {
                    "allowed_roots": [str(self.proj_a), str(self.proj_b)],
                    "audit_log_path": str(self.state_dir / "audit.jsonl"),
                }
            ),
            encoding="utf-8",
        )

        self.server.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "reload_server", "arguments": {"reload_code": True, "reload_config": True}},
            },
            threaded=False,
        )
        msgs = self._read_messages()
        methods = [m.get("method") for m in msgs if "method" in m]
        self.assertIn("notifications/tools/list_changed", methods)
        self.assertIn("notifications/resources/list_changed", methods)
        self.assertIn("notifications/prompts/list_changed", methods)

        resp = next(m for m in msgs if m.get("id") == 2)
        sc = resp["result"]["structuredContent"]
        self.assertTrue(sc["ok"])
        self.assertGreaterEqual(sc["reloaded_modules_count"], 10)
        self.assertIn(str(self.proj_b), sc["allowed_roots"])
        # Verify server guard immediately allows proj_b without restart
        self.assertEqual(self.server.guard.resolve_dir(str(self.proj_b)), str(self.proj_b))

    def test_preflight_syntax_check_catches_syntax_error_safely(self) -> None:
        bad_pkg = self.root / "fake_pkg"
        bad_pkg.mkdir()
        (bad_pkg / "broken.py").write_text("def oops(:\n    pass\n", encoding="utf-8")
        errs = preflight_syntax_check(bad_pkg)
        self.assertEqual(len(errs), 1)
        self.assertEqual(errs[0]["line"], 1)
        self.assertIn("SyntaxError", errs[0]["error"])

    def test_hot_reload_watcher_detects_file_change(self) -> None:
        watch_dir = self.root / "watch_pkg"
        watch_dir.mkdir()
        py_file = watch_dir / "mod.py"
        py_file.write_text("X = 1\n", encoding="utf-8")

        fired = threading.Event()
        seen_flags: list[tuple[bool, bool]] = []

        def _on_change(code_changed: bool, cfg_changed: bool) -> None:
            seen_flags.append((code_changed, cfg_changed))
            fired.set()

        watcher = HotReloadWatcher(
            package_dir=watch_dir,
            config_path=self.cfg_file,
            on_change=_on_change,
            poll_interval=0.1,
            debounce_sec=0.05,
        )
        watcher.start()
        try:
            time.sleep(0.15)
            py_file.write_text("X = 2\n", encoding="utf-8")
            self.assertTrue(fired.wait(timeout=2.0), "Watcher did not fire after .py modification")
            self.assertTrue(seen_flags[0][0])
        finally:
            watcher.stop()


if __name__ == "__main__":
    unittest.main()
