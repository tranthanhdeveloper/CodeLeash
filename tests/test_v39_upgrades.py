"""Unit tests for v3.9.0: Multi-file Atomic Batch Patch, Structured Failure Parser, and Stateful Quality Gate."""

from __future__ import annotations

import io
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

from local_dev_mcp.cli import build_registry
from local_dev_mcp.config import ServerConfig
from local_dev_mcp.failure_parser import parse_test_failures
from local_dev_mcp.protocol import MCPServer


def _git(cwd: Path, *args: str) -> str:
    res = subprocess.run(["git", *args], cwd=str(cwd), capture_output=True, text=True, check=True)
    return res.stdout.strip()


class TestV39Upgrades(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(os.path.realpath(self.tmp.name))
        self.state = self.base / "_state"
        self.state.mkdir(parents=True, exist_ok=True)
        self.proj = self.base / "proj"
        self.proj.mkdir(parents=True, exist_ok=True)

        self.cfg = ServerConfig(
            allowed_roots=[str(self.proj)],
            audit_log_path=self.state / "audit.jsonl",
            agent_mode="off",
        )
        self.registry = build_registry()
        self.out = io.StringIO()
        self.server = MCPServer(self.cfg, self.registry, stdout=self.out)

    def tearDown(self) -> None:
        self.server.shutdown()
        self.tmp.cleanup()

    def _call(self, name: str, arguments: dict) -> dict:
        self.out.seek(0)
        self.out.truncate(0)
        self.server.handle_message(
            {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": arguments}},
            threaded=False,
        )
        return json.loads(self.out.getvalue().strip())["result"]["structuredContent"]

    def _read_resource(self, uri: str) -> dict:
        self.out.seek(0)
        self.out.truncate(0)
        self.server.handle_message(
            {"jsonrpc": "2.0", "id": 2, "method": "resources/read", "params": {"uri": uri}},
            threaded=False,
        )
        text = json.loads(self.out.getvalue().strip())["result"]["contents"][0]["text"]
        return json.loads(text)

    # 1. Multi-File Atomic Batch Patch + Batch Rollback
    def test_batch_patch_aborts_in_memory_without_touching_disk(self) -> None:
        f1 = self.proj / "a.py"
        f2 = self.proj / "b.py"
        f1.write_text("val = 1\n", encoding="utf-8")
        f2.write_text("val = 2\n", encoding="utf-8")

        res = self._call(
            "apply_batch_patch",
            {
                "project_dir": str(self.proj),
                "files": [
                    {"file_path": "a.py", "edits": [{"old_text": "val = 1", "new_text": "val = 10"}]},
                    {"file_path": "b.py", "edits": [{"old_text": "NON_EXISTENT", "new_text": "x"}]},
                ],
            },
        )
        self.assertFalse(res["ok"])
        self.assertEqual(res["failed_file"], "b.py")
        self.assertEqual(res["next_action"]["tool"], "read_file")
        # Crucial: a.py MUST remain untouched on disk!
        self.assertEqual(f1.read_text(encoding="utf-8"), "val = 1\n")

    def test_batch_patch_atomic_compliance_rollback_and_manual_rollback(self) -> None:
        (self.proj / ".mcp-policy.json").write_text(
            json.dumps({"banned_calls": [{"pattern": r"\beval\(", "message": "No eval", "severity": "error"}]}),
            encoding="utf-8",
        )
        f1 = self.proj / "a.py"
        f3 = self.proj / "c.py"
        f1.write_text("def greet():\n    return 'hi'\n", encoding="utf-8")
        f3.write_text("def calc(x):\n    return x + 1\n", encoding="utf-8")

        # File 1 clean, File 2 newly created, File 3 violates eval() -> ALL 3 rolled back!
        bad = self._call(
            "apply_batch_patch",
            {
                "project_dir": str(self.proj),
                "files": [
                    {"file_path": "a.py", "edits": [{"old_text": "'hi'", "new_text": "'hello'"}]},
                    {"file_path": "b_new.py", "create_content": "NEW_CONST = 123\n"},
                    {"file_path": "c.py", "edits": [{"old_text": "x + 1", "new_text": "eval('x + 1')"}]},
                ],
            },
        )
        self.assertFalse(bad["ok"])
        self.assertTrue(bad["rolled_back"])
        self.assertEqual(set(bad["rolled_back_files"]), {"a.py", "b_new.py", "c.py"})
        self.assertIn("c.py", bad["errors_by_file"])
        self.assertEqual(f1.read_text(encoding="utf-8"), "def greet():\n    return 'hi'\n")
        self.assertFalse((self.proj / "b_new.py").exists())
        self.assertEqual(f3.read_text(encoding="utf-8"), "def calc(x):\n    return x + 1\n")

        # Clean batch succeeds
        good = self._call(
            "apply_batch_patch",
            {
                "project_dir": str(self.proj),
                "files": [
                    {"file_path": "a.py", "edits": [{"old_text": "'hi'", "new_text": "'hello'"}]},
                    {"file_path": "b_new.py", "create_content": "NEW_CONST = 123\n"},
                    {"file_path": "c.py", "edits": [{"old_text": "x + 1", "new_text": "x + 2"}]},
                ],
            },
        )
        self.assertTrue(good["ok"])
        self.assertTrue(good["checkpoint_id"].startswith("cp_batch_"))
        self.assertEqual(good["files_count"], 3)
        self.assertTrue((self.proj / "b_new.py").is_file())

        # Manual rollback restores all 3 files (restores a.py & c.py, deletes b_new.py)
        rb = self._call(
            "rollback_checkpoint",
            {"project_dir": str(self.proj), "checkpoint_id": good["checkpoint_id"]},
        )
        self.assertTrue(rb["ok"])
        self.assertTrue(rb["is_batch"])
        self.assertEqual(rb["restored_count"], 3)
        self.assertEqual(f1.read_text(encoding="utf-8"), "def greet():\n    return 'hi'\n")
        self.assertFalse((self.proj / "b_new.py").exists())
        self.assertEqual(f3.read_text(encoding="utf-8"), "def calc(x):\n    return x + 1\n")

    # 2. Structured Test & Lint Failure Parser
    def test_failure_parser_multi_runner(self) -> None:
        sample = "\n".join(
            [
                "FAILED tests/test_math.py::test_add - AssertionError: 1 != 2",
                "src/app.py:14:5: F401 `os` imported but unused",
                "src/app.py:22: error: Incompatible return value type  [return-value]",
                "src/ui.ts(33,9): error TS2345: Argument of type 'number' is not assignable.",
                "/Users/dev/App/View.swift:88:12: error: cannot find 'foo' in scope",
                "Test Case '-[AppTests testLogin]' failed (0.120 seconds).",
                "--- FAIL: TestRouter (0.01s)",
                "    router_test.go:41: expected 200, got 500",
                "error[E0308]: mismatched types",
                " --> src/main.rs:19:5",
            ]
        )
        parsed = parse_test_failures(sample)
        self.assertGreaterEqual(parsed["total_failures"], 8)
        runners = set(parsed["detected_runners"])
        self.assertTrue({"pytest", "ruff", "mypy", "tsc", "xcodebuild", "xctest", "go_test", "cargo"}.issubset(runners))

    def test_job_status_parses_failures_from_full_log_even_beyond_tail(self) -> None:
        # Emit a pytest-style failure at line 1, followed by 250 lines of noise so it falls outside tail_logs(20)
        script = self.proj / "noisy_fail.py"
        script.write_text(
            "import sys\n"
            "print('FAILED tests/test_core.py::test_early - AssertionError: boom')\n"
            "for i in range(250):\n"
            "    print(f'noise line {i}')\n"
            "sys.exit(1)\n",
            encoding="utf-8",
        )
        res = self._call(
            "job_start",
            {
                "project_dir": str(self.proj),
                "binary": "python3",
                "args": ["noisy_fail.py"],
                "initial_wait_sec": 5,
                "tail_lines": 20,
            },
        )
        self.assertEqual(res["status"], "done")
        self.assertEqual(res["exit_code"], 1)
        pf = res.get("parsed_failures") or {}
        self.assertEqual(pf.get("total_failures"), 1)
        self.assertEqual(pf["failures"][0]["file"], "tests/test_core.py")
        self.assertEqual(pf["failures"][0]["test_name"], "test_early")
        self.assertEqual(res["next_action"]["tool"], "read_file")

    # 3. Stateful Quality Gate on git_push
    def test_stateful_quality_gate_blocks_unverified_and_stale_push(self) -> None:
        bare = self.base / "origin.git"
        bare.mkdir()
        _git(bare, "init", "--bare")

        _git(self.proj, "init", "-b", "main")
        _git(self.proj, "config", "user.email", "test@local.dev")
        _git(self.proj, "config", "user.name", "Test User")
        (self.proj / "app.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
        (self.proj / "test_app.py").write_text(
            "import unittest\nfrom app import add\n\n"
            "class T(unittest.TestCase):\n"
            "    def test_add(self):\n"
            "        self.assertEqual(add(1, 2), 3)\n",
            encoding="utf-8",
        )
        _git(self.proj, "add", ".")
        _git(self.proj, "commit", "-m", "init")
        _git(self.proj, "remote", "add", "origin", str(bare))
        _git(self.proj, "push", "-u", "origin", "main")

        _git(self.proj, "checkout", "-b", "feat/gate-test")
        (self.proj / "app.py").write_text("def add(a, b):\n    return a + b\n\ndef mul(a, b):\n    return a * b\n", encoding="utf-8")
        _git(self.proj, "add", "app.py")
        _git(self.proj, "commit", "-m", "feat: mul")

        # 1. Push blocked before compliance & verify
        blocked1 = self._call("git_push", {"project_dir": str(self.proj), "set_upstream": True})
        self.assertFalse(blocked1["ok"])
        self.assertTrue(blocked1["quality_gate_blocked"])
        self.assertEqual(set(blocked1["quality_gate"]["missing_checks"]), {"check_compliance", "run_verify_or_job"})
        self.assertEqual(blocked1["next_action"]["tool"], "check_compliance")

        # 2. Run check_compliance + run_verify (both green)
        comp = self._call("check_compliance", {"project_dir": str(self.proj), "files": ["app.py"]})
        self.assertTrue(comp["ok"])
        ver = self._call("run_verify", {"project_dir": str(self.proj), "binary": "python3", "args": ["-m", "unittest", "test_app.py"]})
        self.assertTrue(ver["ok"])

        # Resource dev://quality/status reflects recorded stamps
        qres = self._read_resource("dev://quality/status")
        self.assertGreaterEqual(qres["count"], 2)

        # 3. Push now succeeds cleanly!
        pushed = self._call("git_push", {"project_dir": str(self.proj), "set_upstream": True})
        self.assertTrue(pushed["ok"], pushed)
        self.assertTrue(pushed["quality_gate"]["ready_to_push"])

        # 4. Modify file after verification -> fingerprint changes -> stamps become stale -> push blocks again!
        (self.proj / "app.py").write_text("def add(a, b):\n    return a + b + 0\n", encoding="utf-8")
        blocked2 = self._call("git_push", {"project_dir": str(self.proj)})
        self.assertFalse(blocked2["ok"])
        self.assertTrue(blocked2["quality_gate_blocked"])
        self.assertTrue(blocked2["quality_gate"]["stamps"]["compliance"]["stale"])


if __name__ == "__main__":
    unittest.main()
