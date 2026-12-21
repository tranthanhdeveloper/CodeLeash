"""Unit tests for v3.6.0 performance and accuracy upgrades (lexer, FTS5, inverted shingles, named impact, exact lines)."""

from __future__ import annotations

import io
import json
import os
import tempfile
import unittest
from pathlib import Path

from local_dev_mcp.cli import build_registry
from local_dev_mcp.config import ServerConfig
from local_dev_mcp.indexer import CodeIndexer, extract_file_intel_detailed
from local_dev_mcp.lexer import split_identifier_tokens, strip_comments_and_strings
from local_dev_mcp.policy import evaluate_file_compliance
from local_dev_mcp.protocol import MCPServer


class TestPerfAndAccuracy(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(os.path.realpath(self.tmp.name))
        self.state_dir = self.root / "_state"
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.project = self.root / "repo"
        self.project.mkdir(parents=True, exist_ok=True)

        self.cfg = ServerConfig(
            allowed_roots=[str(self.project)],
            audit_log_path=self.state_dir / "audit.jsonl",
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

    def test_lexer_eliminates_string_comment_false_positives_and_url_false_negatives(self) -> None:
        ts_code = (
            'const doc = "never call eval() or console.log()";\n'
            "/* block comment\n"
            "   eval('x')\n"
            "*/\n"
            'const endpoint = "https://api.local/v1"; eval(userInput);\n'
        )
        sanitized = strip_comments_and_strings(ts_code, "typescript")
        self.assertEqual(len(sanitized.splitlines()), len(ts_code.splitlines()))
        self.assertNotIn("console.log", sanitized)

        policy = {
            "version": "1.0",
            "check_syntax": True,
            "banned_calls": [
                {
                    "id": "no-eval",
                    "pattern": "eval",
                    "severity": "error",
                    "file_globs": ["*.ts"],
                    "message": "No eval",
                }
            ],
            "banned_imports": [],
            "architecture_boundaries": [],
            "scoped_rules": [],
            "duplicate_check": {"enabled": False},
        }
        report = evaluate_file_compliance(str(self.project), "src/app.ts", ts_code, policy=policy, run_duplicate_check=False)
        self.assertFalse(report["ok"])
        # Must trigger ONLY on line 5 (after the https:// URL), NOT on line 1 (string) or line 3 (block comment)
        self.assertEqual(len(report["errors"]), 1)
        self.assertEqual(report["errors"][0]["line"], 5)

        # Nested Swift block comments must also be sanitized cleanly
        swift_code = (
            "/* outer /* nested fatalError(\"ignored\") */ still comment\n"
            "   fatalError(\"ignored2\")\n"
            "*/\n"
            "let ok = 1\n"
        )
        swift_san = strip_comments_and_strings(swift_code, "swift")
        self.assertNotIn("fatalError", swift_san)

    def test_exact_import_line_numbers_and_named_symbol_impact(self) -> None:
        (self.project / "src" / "utils").mkdir(parents=True)
        (self.project / "src" / "features").mkdir(parents=True)
        (self.project / "src" / "utils" / "pricing.py").write_text(
            "def compute_margin(price: float, cost: float) -> float:\n"
            "    return price - cost\n",
            encoding="utf-8",
        )
        (self.project / "src" / "features" / "checkout.py").write_text(
            '"""Checkout module."""\n\n'
            "import os\n\n"
            "from src.utils.pricing import compute_margin\n\n"
            "def total() -> float:\n"
            "    return compute_margin(100.0, 60.0)\n",
            encoding="utf-8",
        )

        # Named symbol impact must find checkout.py at exact line 5
        impact = self._call("get_symbol_impact", {"project_dir": str(self.project), "target": "compute_margin"})
        self.assertTrue(impact["ok"])
        self.assertEqual(impact["imported_by_count"], 1)
        self.assertEqual(impact["imported_by"][0]["file"], "src/features/checkout.py")
        self.assertEqual(impact["imported_by"][0]["line"], 5)
        self.assertEqual(impact["imported_by"][0]["imported_symbol"], "compute_margin")

        # Banned import violation must report exact line 5 instead of hardcoded line 1
        pol = {
            "version": "1.0",
            "check_syntax": True,
            "banned_calls": [],
            "banned_imports": [
                {
                    "id": "no-pricing",
                    "module": "src.utils.pricing",
                    "severity": "error",
                    "file_globs": ["*.py"],
                    "message": "Disallowed",
                }
            ],
            "architecture_boundaries": [],
            "scoped_rules": [],
            "duplicate_check": {"enabled": False},
        }
        src = (self.project / "src" / "features" / "checkout.py").read_text(encoding="utf-8")
        rep = evaluate_file_compliance(str(self.project), "src/features/checkout.py", src, policy=pol, run_duplicate_check=False)
        self.assertEqual(rep["errors"][0]["line"], 5)

    def test_vue_sfc_preserves_line_numbers_and_ts_class_methods(self) -> None:
        vue_src = (
            "<template>\n"
            "  <div>Hello</div>\n"
            "</template>\n"
            "\n"
            "<script setup lang=\"ts\">\n"
            "import { formatPrice } from '../lib/money'\n"
            "\n"
            "export function renderCard(v: number) {\n"
            "  const brace = \"}\"; // should not end block early\n"
            "  return formatPrice(v)\n"
            "}\n"
            "</script>\n"
        )
        lang, syms, imps = extract_file_intel_detailed("src/components/Card.vue", vue_src)
        self.assertEqual(lang, "typescript")
        self.assertEqual(imps[0].line, 6)
        self.assertIn("formatPrice", imps[0].names)
        self.assertEqual(syms[0].name, "renderCard")
        self.assertEqual(syms[0].start_line, 8)
        self.assertEqual(syms[0].end_line, 11)

        ts_cls = (
            "export class OrderService {\n"
            "  async fetchOrder(id: string): Promise<void> {\n"
            "    const s = \"}\";\n"
            "    return;\n"
            "  }\n"
            "}\n"
        )
        _, ts_syms, _ = extract_file_intel_detailed("src/order.ts", ts_cls)
        names = [s.name for s in ts_syms]
        self.assertIn("OrderService", names)
        self.assertIn("OrderService.fetchOrder", names)

    def test_fts5_camelcase_find_reusable_and_apply_patch_candidate_lines(self) -> None:
        self.assertEqual(split_identifier_tokens("HTTPClient_formatPrice"), ["http", "client", "format", "price"])

        (self.project / "src" / "lib").mkdir(parents=True)
        (self.project / "src" / "lib" / "money.ts").write_text(
            "export function formatCurrencyVnd(amount: number) {\n"
            "  return `${amount} VND`;\n"
            "}\n",
            encoding="utf-8",
        )
        res = self._call("find_reusable", {"project_dir": str(self.project), "query": "currency vnd"})
        self.assertTrue(res["ok"])
        self.assertGreaterEqual(res["count"], 1)
        self.assertEqual(res["matches"][0]["name"], "formatCurrencyVnd")

        # Test apply_patch candidate_lines on ambiguous old_text
        (self.project / "dup.py").write_text("x = 1\nval = 0\ny = 2\nval = 0\n", encoding="utf-8")
        amb = self._call(
            "apply_patch",
            {
                "project_dir": str(self.project),
                "file_path": "dup.py",
                "edits": [{"old_text": "val = 0", "new_text": "val = 1"}],
            },
        )
        self.assertFalse(amb["ok"])
        self.assertEqual(amb["candidate_lines"], [2, 4])


if __name__ == "__main__":
    unittest.main()
