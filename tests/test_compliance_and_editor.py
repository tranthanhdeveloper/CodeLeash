"""Unit tests for code indexer, policy compliance engine, surgical apply_patch Atomic Gate, rollback, and prompts."""

from __future__ import annotations

import io
import json
import os
import tempfile
import unittest
from pathlib import Path

from local_dev_mcp.cli import build_registry
from local_dev_mcp.config import ServerConfig
from local_dev_mcp.protocol import MCPServer


class TestComplianceAndEditor(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(os.path.realpath(self.tmp.name))
        self.state_dir = self.root / "_state"
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.project = self.root / "demo_repo"
        self.project.mkdir(parents=True, exist_ok=True)

        # Create reusable helper & sample files
        (self.project / "src" / "utils").mkdir(parents=True, exist_ok=True)
        (self.project / "src" / "ui").mkdir(parents=True, exist_ok=True)
        (self.project / "src" / "db").mkdir(parents=True, exist_ok=True)

        (self.project / "src" / "utils" / "money.py").write_text(
            '"""Currency formatting utilities."""\n\n'
            "def format_vnd(amount: float) -> str:\n"
            '    """Format number as Vietnamese Dong string."""\n'
            "    rounded = int(round(amount))\n"
            "    formatted = f'{rounded:,}'.replace(',', '.')\n"
            "    suffix = ' VND'\n"
            "    result = formatted + suffix\n"
            "    return result\n",
            encoding="utf-8",
        )
        (self.project / "src" / "ui" / "view.py").write_text(
            "from src.utils.money import format_vnd\n\n"
            "def render_price(val: float) -> str:\n"
            "    return format_vnd(val)\n",
            encoding="utf-8",
        )
        (self.project / ".mcp-policy.json").write_text(
            json.dumps(
                {
                    "version": "1.0",
                    "check_syntax": True,
                    "reusable_paths": ["src/utils"],
                    "banned_calls": [
                        {
                            "id": "no-eval",
                            "pattern": "eval",
                            "severity": "error",
                            "file_globs": ["*.py"],
                            "message": "Do not use eval().",
                            "replacement": "Use json.loads() or ast.literal_eval().",
                        },
                        {
                            "id": "no-legacy-auth",
                            "pattern": "legacy_auth",
                            "severity": "error",
                            "file_globs": ["*.py"],
                            "message": "legacy_auth() is deprecated.",
                            "replacement": "Use auth_v2.verify_token().",
                        },
                    ],
                    "banned_imports": [
                        {
                            "id": "no-raw-requests",
                            "module": "requests",
                            "severity": "error",
                            "file_globs": ["src/**/*.py"],
                            "message": "Do not import requests directly.",
                            "replacement": "Use src.core.http_client.",
                        }
                    ],
                    "architecture_boundaries": [
                        {
                            "id": "ui-no-db",
                            "from_glob": "src/ui/**",
                            "forbid_import": "src.db",
                            "severity": "error",
                            "message": "UI layer cannot import DB layer directly.",
                            "replacement": "Call a service layer function instead.",
                        }
                    ],
                    "scoped_rules": [
                        {
                            "glob": "src/ui/**",
                            "rules": ["UI files must stay pure and never import src.db."],
                        }
                    ],
                    "duplicate_check": {
                        "enabled": True,
                        "min_lines": 4,
                        "similarity_threshold": 0.6,
                        "severity": "warn",
                    },
                },
                indent=2,
            ),
            encoding="utf-8",
        )

        self.cfg = ServerConfig(
            allowed_roots=[str(self.project)],
            audit_log_path=self.state_dir / "audit.jsonl",
            agent_mode="off",
        )
        self.registry = build_registry()
        self.out = io.StringIO()
        self.server = MCPServer(self.cfg, self.registry, stdout=self.out)

    def tearDown(self) -> None:
        self.server.services.stop_all()
        self.tmp.cleanup()

    def _call_tool(self, name: str, arguments: dict) -> dict:
        self.out.seek(0)
        self.out.truncate(0)
        self.server.handle_message(
            {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": arguments}},
            threaded=False,
        )
        resp = json.loads(self.out.getvalue().strip())
        return resp["result"]["structuredContent"]

    def _rpc(self, method: str, params: dict | None = None) -> dict:
        self.out.seek(0)
        self.out.truncate(0)
        self.server.handle_message(
            {"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}},
            threaded=False,
        )
        return json.loads(self.out.getvalue().strip())

    def test_prompts_registered_and_renderable(self) -> None:
        init = self._rpc("initialize", {"protocolVersion": "2025-11-25"})
        self.assertIn("prompts", init["result"]["capabilities"])

        plist = self._rpc("prompts/list")
        names = {p["name"] for p in plist["result"]["prompts"]}
        self.assertIn("implement_with_compliance", names)
        self.assertIn("review_changes", names)

        got = self._rpc(
            "prompts/get",
            {"name": "implement_with_compliance", "arguments": {"project_dir": str(self.project), "task": "Add tax calc"}},
        )
        self.assertIn("find_reusable", got["result"]["messages"][0]["content"]["text"])

    def test_outline_find_reusable_and_impact(self) -> None:
        outline = self._call_tool("get_file_outline", {"project_dir": str(self.project), "file_path": "src/utils/money.py"})
        self.assertTrue(outline["ok"])
        self.assertEqual(outline["symbols"][0]["name"], "format_vnd")
        self.assertIn("Vietnamese Dong", outline["symbols"][0]["doc"])

        reusable = self._call_tool("find_reusable", {"project_dir": str(self.project), "query": "format vnd"})
        self.assertTrue(reusable["ok"])
        self.assertGreaterEqual(reusable["count"], 1)
        self.assertEqual(reusable["matches"][0]["name"], "format_vnd")
        self.assertTrue(reusable["matches"][0]["in_reusable_path"])

        impact = self._call_tool("get_symbol_impact", {"project_dir": str(self.project), "target": "money"})
        self.assertTrue(impact["ok"])
        self.assertEqual(impact["imported_by"][0]["file"], "src/ui/view.py")

    def test_read_file_injects_scoped_rules(self) -> None:
        res = self._call_tool("read_file", {"project_dir": str(self.project), "file_path": "src/ui/view.py"})
        self.assertTrue(res["ok"])
        self.assertIn("UI files must stay pure", res["scoped_rules"][0])

    def test_atomic_gate_rejects_and_rolls_back_banned_call_and_boundary(self) -> None:
        view_path = self.project / "src" / "ui" / "view.py"
        before = view_path.read_text(encoding="utf-8")

        # 1. Banned call (legacy_auth) -> rejected & auto-rolled back
        res = self._call_tool(
            "apply_patch",
            {
                "project_dir": str(self.project),
                "file_path": "src/ui/view.py",
                "edits": [{"old_text": "return format_vnd(val)", "new_text": "legacy_auth()\n    return format_vnd(val)"}],
            },
        )
        self.assertFalse(res["ok"])
        self.assertTrue(res["rolled_back"])
        self.assertEqual(res["errors"][0]["rule_id"], "no-legacy-auth")
        self.assertEqual(view_path.read_text(encoding="utf-8"), before)

        # 2. Architecture boundary violation (src/ui importing src.db) -> rejected & rolled back
        res2 = self._call_tool(
            "apply_patch",
            {
                "project_dir": str(self.project),
                "file_path": "src/ui/view.py",
                "edits": [{"old_text": "from src.utils.money import format_vnd", "new_text": "import src.db.conn\nfrom src.utils.money import format_vnd"}],
            },
        )
        self.assertFalse(res2["ok"])
        self.assertTrue(res2["rolled_back"])
        self.assertEqual(res2["errors"][0]["rule_id"], "ui-no-db")
        self.assertEqual(view_path.read_text(encoding="utf-8"), before)

        # 3. Comment mentioning eval() in Python must NOT trigger false positive
        res3 = self._call_tool(
            "apply_patch",
            {
                "project_dir": str(self.project),
                "file_path": "src/ui/view.py",
                "edits": [{"old_text": "return format_vnd(val)", "new_text": "# never call eval() here\n    return format_vnd(val)"}],
            },
        )
        self.assertTrue(res3["ok"])
        self.assertIn("checkpoint_id", res3)

        # 4. Rollback restores exact original content
        rb = self._call_tool(
            "rollback_checkpoint",
            {"project_dir": str(self.project), "checkpoint_id": res3["checkpoint_id"]},
        )
        self.assertTrue(rb["ok"])
        self.assertEqual(view_path.read_text(encoding="utf-8"), before)

    def test_duplicate_code_warning_on_new_file(self) -> None:
        dup_code = (
            "def my_money_formatter(x: float) -> str:\n"
            "    rounded = int(round(x))\n"
            "    formatted = f'{rounded:,}'.replace(',', '.')\n"
            "    suffix = ' VND'\n"
            "    result = formatted + suffix\n"
            "    return result\n"
        )
        res = self._call_tool(
            "apply_patch",
            {
                "project_dir": str(self.project),
                "file_path": "src/ui/dup_helper.py",
                "create_content": dup_code,
            },
        )
        self.assertTrue(res["ok"])
        rule_ids = [w["rule_id"] for w in res["warnings"]]
        self.assertIn("code-reuse-duplicate", rule_ids)
        self.assertEqual(res["warnings"][0]["existing_file"], "src/utils/money.py")

        # Rollback deletes the newly created file
        rb = self._call_tool(
            "rollback_checkpoint",
            {"project_dir": str(self.project), "checkpoint_id": res["checkpoint_id"]},
        )
        self.assertTrue(rb["ok"])
        self.assertEqual(rb["action"], "deleted_created_file")
        self.assertFalse((self.project / "src" / "ui" / "dup_helper.py").exists())

    def test_apply_patch_check_duplicates_false_and_repo_rules_fail_fast(self) -> None:
        dup_code = (
            "def my_money_formatter(x: float) -> str:\n"
            "    rounded = int(round(x))\n"
            "    formatted = f'{rounded:,}'.replace(',', '.')\n"
            "    suffix = ' VND'\n"
            "    result = formatted + suffix\n"
            "    return result\n"
        )
        res = self._call_tool(
            "apply_patch",
            {
                "project_dir": str(self.project),
                "file_path": "src/ui/fast_helper.py",
                "create_content": dup_code,
                "check_duplicates": False,
            },
        )
        self.assertTrue(res["ok"])
        self.assertEqual(res["warnings"], [])

        # Repo-local .agent/rules/run_checks.py fails fast inside check_compliance
        rules_script = self.project / ".agent" / "rules" / "run_checks.py"
        rules_script.parent.mkdir(parents=True, exist_ok=True)
        rules_script.write_text("import sys\nprint('nesting depth 4 > max 3', file=sys.stderr)\nsys.exit(1)\n", encoding="utf-8")
        comp_fail = self._call_tool(
            "check_compliance",
            {"project_dir": str(self.project), "files": ["src/ui/fast_helper.py"], "check_duplicates": False},
        )
        self.assertFalse(comp_fail["ok"])
        self.assertTrue(comp_fail["repo_rules"]["detected"])
        self.assertFalse(comp_fail["repo_rules"]["passed"])
        self.assertEqual(comp_fail["repo_rules"]["exit_code"], 1)
        self.assertIn("nesting depth 4 > max 3", comp_fail["repo_rules"]["stderr"])
        self.assertTrue(any(e["rule_id"] == "repo-rules-check" for e in comp_fail["errors"]))

        # Passing run_repo_rules=False bypasses the repo script cleanly
        comp_skip = self._call_tool(
            "check_compliance",
            {
                "project_dir": str(self.project),
                "files": ["src/ui/fast_helper.py"],
                "check_duplicates": False,
                "run_repo_rules": False,
            },
        )
        self.assertTrue(comp_skip["ok"])
        self.assertFalse(comp_skip["repo_rules"]["detected"])

    def test_apply_batch_patch_check_duplicates_false_still_enforces_errors(self) -> None:
        dup_code = (
            "def batch_money_formatter(x: float) -> str:\n"
            "    rounded = int(round(x))\n"
            "    formatted = f'{rounded:,}'.replace(',', '.')\n"
            "    suffix = ' VND'\n"
            "    result = formatted + suffix\n"
            "    return result\n"
        )
        # 1. check_duplicates=False skips duplicate warnings across batch files
        ok_batch = self._call_tool(
            "apply_batch_patch",
            {
                "project_dir": str(self.project),
                "check_duplicates": False,
                "files": [
                    {"file_path": "src/ui/batch_helper.py", "create_content": dup_code},
                ],
            },
        )
        self.assertTrue(ok_batch["ok"], ok_batch)
        self.assertEqual(ok_batch["warnings_by_file"], {})

        # 2. check_duplicates=False STILL rejects banned calls and rolls back ALL files atomically
        bad_batch = self._call_tool(
            "apply_batch_patch",
            {
                "project_dir": str(self.project),
                "check_duplicates": False,
                "files": [
                    {"file_path": "src/ui/clean_sibling.py", "create_content": "def ok_fn() -> int:\n    return 1\n"},
                    {"file_path": "src/ui/bad_sibling.py", "create_content": "x = eval('1 + 1')\n"},
                ],
            },
        )
        self.assertFalse(bad_batch["ok"])
        self.assertTrue(bad_batch["rolled_back"])
        self.assertIn("src/ui/bad_sibling.py", bad_batch["errors_by_file"])
        self.assertFalse((self.project / "src" / "ui" / "clean_sibling.py").exists())
        self.assertFalse((self.project / "src" / "ui" / "bad_sibling.py").exists())

    def test_repo_rules_check_pass_and_fail_safe_next_action(self) -> None:
        from local_dev_mcp.quality_gate import QualityGateStore

        rules_script = self.project / ".agent" / "rules" / "run_checks.py"
        rules_script.parent.mkdir(parents=True, exist_ok=True)
        (self.project / "src" / "ui" / "simple.py").write_text("def ok() -> int:\n    return 42\n", encoding="utf-8")

        # 1. Failing repo rules script must NOT direct apply_patch at .agent/rules/run_checks.py
        rules_script.write_text("import sys\nprint('rule failed', file=sys.stderr)\nsys.exit(1)\n", encoding="utf-8")
        fail_res = self._call_tool(
            "check_compliance",
            {"project_dir": str(self.project), "files": ["src/ui/simple.py"], "check_duplicates": False},
        )
        self.assertFalse(fail_res["ok"])
        self.assertTrue(fail_res["repo_rules"]["detected"])
        self.assertFalse(fail_res["repo_rules"]["passed"])
        next_args = (fail_res.get("next_action") or {}).get("args") or {}
        self.assertNotEqual(next_args.get("file_path"), ".agent/rules/run_checks.py")
        gate = QualityGateStore(state_dir=self.state_dir).check(str(self.project), fail_res["quality_gate_fingerprint"])
        self.assertFalse(gate["compliance_verified"])

        # 2. Passing repo rules script records compliance stamp as verified
        rules_script.write_text("print('ALL RULES PASSED')\n", encoding="utf-8")
        pass_res = self._call_tool(
            "check_compliance",
            {"project_dir": str(self.project), "files": ["src/ui/simple.py"], "check_duplicates": False},
        )
        self.assertTrue(pass_res["ok"], pass_res)
        self.assertTrue(pass_res["repo_rules"]["detected"])
        self.assertTrue(pass_res["repo_rules"]["passed"])
        self.assertIn("ALL RULES PASSED", pass_res["repo_rules"]["stdout"])
        gate_ok = QualityGateStore(state_dir=self.state_dir).check(str(self.project), pass_res["quality_gate_fingerprint"])
        self.assertTrue(gate_ok["compliance_verified"])


if __name__ == "__main__":
    unittest.main()
