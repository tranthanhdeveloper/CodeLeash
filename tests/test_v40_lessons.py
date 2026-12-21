"""Unit tests for v4.0.0: Evidence-based Bug Memory, Anti-Rot TTL/Anchors, Two-Sided Rule Gate, and Regression Test Integrity."""

from __future__ import annotations

import io
import json
import os
import tempfile
import time
import unittest
from pathlib import Path

from local_dev_mcp.cli import build_registry
from local_dev_mcp.config import ServerConfig
from local_dev_mcp.lessons import LessonStore
from local_dev_mcp.protocol import MCPServer


class TestV40LessonsAndIntegrity(unittest.TestCase):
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

    def _call_raw(self, name: str, arguments: dict) -> dict:
        self.out.seek(0)
        self.out.truncate(0)
        self.server.handle_message(
            {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": arguments}},
            threaded=False,
        )
        return json.loads(self.out.getvalue().strip())["result"]

    def _call(self, name: str, arguments: dict) -> dict:
        return self._call_raw(name, arguments)["structuredContent"]

    def _read_resource(self, uri: str) -> dict:
        self.out.seek(0)
        self.out.truncate(0)
        self.server.handle_message(
            {"jsonrpc": "2.0", "id": 2, "method": "resources/read", "params": {"uri": uri}},
            threaded=False,
        )
        text = json.loads(self.out.getvalue().strip())["result"]["contents"][0]["text"]
        return json.loads(text)

    def test_rejects_deny_only_and_anchorless_lessons(self) -> None:
        # Missing instead_do -> rejected
        r1 = self._call_raw(
            "record_bug_lesson",
            {
                "project_dir": str(self.proj),
                "title": "Bad rule",
                "root_cause": "Used eval",
                "instead_do": "",
                "file_anchors": ["app.py"],
            },
        )
        self.assertTrue(r1.get("isError"))
        self.assertIn("instead_do", r1["content"][0]["text"])

        # Missing all anchors (file_anchors, symbol_anchors, error_signature) -> rejected
        r2 = self._call_raw(
            "record_bug_lesson",
            {
                "project_dir": str(self.proj),
                "title": "Vague global note",
                "root_cause": "Forgot something",
                "instead_do": "Always check twice",
            },
        )
        self.assertTrue(r2.get("isError"))
        self.assertIn("anchor", r2["content"][0]["text"].lower())

    def test_two_sided_rule_gate_and_policy_promotion(self) -> None:
        (self.proj / "auth.py").write_text("def check():\n    return True\n", encoding="utf-8")

        # Overly broad regex matches good_example -> MUST fail Two-Sided Rule Gate!
        bad_reg = self._call_raw(
            "record_bug_lesson",
            {
                "project_dir": str(self.proj),
                "title": "No bare print",
                "root_cause": "Leaked debug logs",
                "instead_do": "Use logger.info()",
                "file_anchors": ["auth.py"],
                "anti_pattern_regex": r"log|print",
                "bad_example": "print('secret')",
                "good_example": "logger.info('ok')",
            },
        )
        self.assertTrue(bad_reg.get("isError"))
        self.assertIn("Positive Completion", bad_reg["content"][0]["text"])

        # Tight regex passes Two-Sided Rule Gate
        good = self._call(
            "record_bug_lesson",
            {
                "project_dir": str(self.proj),
                "title": "No bare print in auth",
                "root_cause": "Leaked debug logs to stdout",
                "instead_do": "Use logger.info() instead of print()",
                "file_anchors": ["auth.py"],
                "anti_pattern_regex": r"\bprint\(",
                "bad_example": "print('debug')",
                "good_example": "logger.info('debug')",
            },
        )
        self.assertTrue(good["ok"])
        lesson_id = good["lesson"]["lesson_id"]

        # Promote to .mcp-policy.json
        promo = self._call(
            "promote_lesson_to_policy",
            {"project_dir": str(self.proj), "lesson_id": lesson_id},
        )
        self.assertTrue(promo["ok"])
        self.assertEqual(promo["lesson_status"], "promoted")
        pol = json.loads((self.proj / ".mcp-policy.json").read_text(encoding="utf-8"))
        self.assertTrue(any(b.get("pattern") == r"\bprint\(" for b in pol.get("banned_calls", [])))

    def test_precision_read_file_injection_and_auto_stale_pruning(self) -> None:
        target = self.proj / "cache.py"
        other = self.proj / "other.py"
        target.write_text("x = 1\n", encoding="utf-8")
        other.write_text("y = 2\n", encoding="utf-8")

        rec = self._call(
            "record_bug_lesson",
            {
                "project_dir": str(self.proj),
                "title": "Cache key collision",
                "root_cause": "Missing tenant_id in key",
                "instead_do": "Always prefix cache keys with f'{tenant_id}:{key}'",
                "file_anchors": ["cache.py"],
            },
        )
        self.assertTrue(rec["ok"])

        # 1. Reading anchored file -> injects past_bug_warnings
        rd_hit = self._call("read_file", {"project_dir": str(self.proj), "file_path": "cache.py"})
        self.assertEqual(len(rd_hit.get("past_bug_warnings", [])), 1)
        self.assertIn("tenant_id", rd_hit["past_bug_warnings"][0]["instead_do"])

        # 2. Reading unrelated file -> ZERO noise (no past_bug_warnings)
        rd_miss = self._call("read_file", {"project_dir": str(self.proj), "file_path": "other.py"})
        self.assertNotIn("past_bug_warnings", rd_miss)

        # 3. Live resource dev://lessons/active shows 1 active lesson
        res = self._read_resource("dev://lessons/active")
        self.assertEqual(res["count"], 1)

        # 4. Delete anchored file -> auto-pruned to stale on next search!
        target.unlink()
        srch = self._call("search_bug_lessons", {"project_dir": str(self.proj)})
        self.assertEqual(srch["count"], 0)
        self.assertEqual(srch["pruned_stale"], 1)

        # 5. TTL expiry also auto-prunes
        other_rec = self._call(
            "record_bug_lesson",
            {
                "project_dir": str(self.proj),
                "title": "Expired rule",
                "root_cause": "Old quirk",
                "instead_do": "Use v2 API",
                "file_anchors": ["other.py"],
            },
        )
        lid = other_rec["lesson"]["lesson_id"]
        store = LessonStore(state_dir=self.state)
        conn = store._connect()
        try:
            conn.execute("UPDATE lessons SET expires_at = ? WHERE lesson_id = ?", (time.time() - 10, lid))
            conn.commit()
        finally:
            conn.close()

        rd_expired = self._call("read_file", {"project_dir": str(self.proj), "file_path": "other.py"})
        self.assertNotIn("past_bug_warnings", rd_expired)

    def test_deja_vu_match_on_job_failure(self) -> None:
        script = self.proj / "fail_runner.py"
        script.write_text(
            "import sys\nprint('src/db.py:12: error: OperationalError: no such column: path [db]')\nsys.exit(1)\n",
            encoding="utf-8",
        )
        (self.proj / "src").mkdir()
        (self.proj / "src" / "db.py").write_text("x = 1\n", encoding="utf-8")

        self._call(
            "record_bug_lesson",
            {
                "project_dir": str(self.proj),
                "title": "SQLite files table uses rel_path",
                "root_cause": "Queried 'path' instead of 'rel_path'",
                "instead_do": "Always SELECT rel_path FROM files",
                "file_anchors": ["src/db.py"],
                "error_signature": "no such column: path",
            },
        )

        res = self._call(
            "job_start",
            {
                "project_dir": str(self.proj),
                "binary": "python3",
                "args": ["fail_runner.py"],
                "initial_wait_sec": 5,
            },
        )
        self.assertEqual(res["exit_code"], 1)
        matches = res.get("known_bug_matches") or []
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0]["hit_count"], 1)
        self.assertIn("rel_path", matches[0]["instead_do"])

    def test_regression_test_integrity_warnings_in_apply_patch(self) -> None:
        tfile = self.proj / "test_orders.py"
        tfile.write_text(
            "import unittest\n\n"
            "class TestOrders(unittest.TestCase):\n"
            "    def test_one(self):\n"
            "        self.assertEqual(1, 1)\n"
            "        self.assertTrue(True)\n\n"
            "    def test_two(self):\n"
            "        self.assertEqual(2, 2)\n",
            encoding="utf-8",
        )

        # Agent deletes test_two, removes an assertion, and adds @unittest.skip
        res = self._call(
            "apply_patch",
            {
                "project_dir": str(self.proj),
                "file_path": "test_orders.py",
                "edits": [
                    {
                        "old_text": "    def test_one(self):\n        self.assertEqual(1, 1)\n        self.assertTrue(True)\n\n    def test_two(self):\n        self.assertEqual(2, 2)\n",
                        "new_text": "    @unittest.skip('flaky')\n    def test_one(self):\n        self.assertEqual(1, 1)\n",
                    }
                ],
            },
        )
        self.assertTrue(res["ok"])
        rules = {w["rule"] for w in res.get("test_integrity_warnings", [])}
        self.assertEqual(
            rules,
            {"regression_test_removed", "regression_assertion_weakened", "regression_test_skipped"},
        )


if __name__ == "__main__":
    unittest.main()
