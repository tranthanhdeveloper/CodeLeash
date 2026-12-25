"""Unit tests for code indexer, policy compliance engine, surgical apply_patch Atomic Gate, rollback, and prompts."""

from __future__ import annotations

import io
import json
import os
import tempfile
import unittest
from pathlib import Path

from codeleash.cli import build_registry
from codeleash.config import ServerConfig
from codeleash.protocol import MCPServer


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
        from codeleash.quality_gate import QualityGateStore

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

        # 2. Passing repo rules script records compliance stamp as verified (with full duplicate check)
        rules_script.write_text("print('ALL RULES PASSED')\n", encoding="utf-8")
        pass_res = self._call_tool(
            "check_compliance",
            {"project_dir": str(self.project), "files": ["src/ui/simple.py"], "check_duplicates": True},
        )
        self.assertTrue(pass_res["ok"], pass_res)
        self.assertTrue(pass_res["repo_rules"]["detected"])
        self.assertTrue(pass_res["repo_rules"]["passed"])
        self.assertIn("ALL RULES PASSED", pass_res["repo_rules"]["stdout"])
        gate_ok = QualityGateStore(state_dir=self.state_dir).check(str(self.project), pass_res["quality_gate_fingerprint"])
        self.assertTrue(gate_ok["compliance_verified"])

        # 3. Stage-based run_checks.py (exit 2 with usage mentioning 'repo') auto-retries with 'repo'
        rules_script.write_text(
            "import sys\n"
            "stage = sys.argv[1] if len(sys.argv) > 1 else ''\n"
            "if stage not in ('pre-commit', 'repo'):\n"
            "    print('usage: run_checks.py pre-commit|repo [args]', file=sys.stderr)\n"
            "    sys.exit(2)\n"
            "print(f'STAGE OK: {stage}')\n",
            encoding="utf-8",
        )
        stage_res = self._call_tool(
            "check_compliance",
            {"project_dir": str(self.project), "files": ["src/ui/simple.py"], "check_duplicates": False},
        )
        self.assertTrue(stage_res["ok"], stage_res)
        self.assertTrue(stage_res["repo_rules"]["passed"])
        self.assertIn("STAGE OK: repo", stage_res["repo_rules"]["stdout"])
        self.assertEqual(stage_res["repo_rules"]["checks"][0]["args"], ["repo"])

        # 4. Explicit repo_rules_args in .mcp-policy.json overrides default invocation
        policy_path = self.project / ".mcp-policy.json"
        pol = json.loads(policy_path.read_text(encoding="utf-8"))
        pol["repo_rules_args"] = ["pre-commit"]
        policy_path.write_text(json.dumps(pol, indent=2), encoding="utf-8")
        explicit_res = self._call_tool(
            "check_compliance",
            {"project_dir": str(self.project), "files": ["src/ui/simple.py"], "check_duplicates": False},
        )
        self.assertTrue(explicit_res["ok"], explicit_res)
        self.assertIn("STAGE OK: pre-commit", explicit_res["repo_rules"]["stdout"])
        self.assertEqual(explicit_res["repo_rules"]["checks"][0]["args"], ["pre-commit"])

    def test_size_limits_file_and_function_warn_error_and_exclude_globs(self) -> None:
        policy_path = self.project / ".mcp-policy.json"
        pol = json.loads(policy_path.read_text(encoding="utf-8"))
        pol["size_limits"] = {
            "enabled": True,
            "max_file_lines": {"warn": 15, "error": 25},
            "max_function_lines": {"warn": 8, "error": 14},
            "exclude_globs": ["**/generated/**"],
        }
        policy_path.write_text(json.dumps(pol, indent=2), encoding="utf-8")

        # 1. File over warn (18 lines) with a 10-line function -> warnings only, ok=True
        warn_lines = ["def medium_fn(x: int) -> int:"] + [f"    x += {i}" for i in range(1, 10)] + ["    return x"]
        warn_lines += [f"CONST_{i} = {i}" for i in range(1, 8)]
        warn_res = self._call_tool(
            "apply_patch",
            {
                "project_dir": str(self.project),
                "file_path": "src/ui/medium_view.py",
                "create_content": "\n".join(warn_lines) + "\n",
                "check_duplicates": False,
            },
        )
        self.assertTrue(warn_res["ok"], warn_res)
        warn_ids = {w["rule_id"] for w in warn_res["warnings"]}
        self.assertIn("max-file-lines", warn_ids)
        self.assertIn("max-function-lines", warn_ids)

        # 2. File over error (30 lines) with 16-line function -> blocked & rolled back
        err_lines = ["def huge_fn(x: int) -> int:"] + [f"    x += {i}" for i in range(1, 16)] + ["    return x"]
        err_lines += [f"C_{i} = {i}" for i in range(1, 15)]
        err_res = self._call_tool(
            "apply_patch",
            {
                "project_dir": str(self.project),
                "file_path": "src/ui/huge_view.py",
                "create_content": "\n".join(err_lines) + "\n",
                "check_duplicates": False,
            },
        )
        self.assertFalse(err_res["ok"])
        self.assertTrue(err_res["rolled_back"])
        err_ids = {e["rule_id"] for e in err_res["errors"]}
        self.assertIn("max-file-lines", err_ids)
        self.assertIn("max-function-lines", err_ids)

        # 3. Excluded path bypasses size_limits cleanly
        (self.project / "src" / "generated").mkdir(parents=True, exist_ok=True)
        excl_res = self._call_tool(
            "apply_patch",
            {
                "project_dir": str(self.project),
                "file_path": "src/generated/big_gen.py",
                "create_content": "\n".join(err_lines) + "\n",
                "check_duplicates": False,
            },
        )
        self.assertTrue(excl_res["ok"], excl_res)

    def test_idf_boilerplate_filtering_and_check_duplicates_false_gate_guard(self) -> None:
        from codeleash.quality_gate import QualityGateStore

        # Create 6 files sharing identical boilerplate header block so IDF suppresses it (>= max(5, 25%))
        boilerplate = (
            "def common_setup_frame(ctx):\n"
            "    ctx.begin_layout()\n"
            "    ctx.apply_padding(12)\n"
            "    ctx.apply_theme('dark')\n"
            "    ctx.commit_layout()\n"
            "    return ctx\n"
        )
        for idx in range(6):
            (self.project / "src" / "ui" / f"screen_{idx}.py").write_text(
                f"{boilerplate}\ndef unique_screen_{idx}(v: int) -> int:\n    return v + {idx}\n",
                encoding="utf-8",
            )
        new_screen = f"{boilerplate}\ndef unique_screen_99(v: int) -> int:\n    return v * 99\n"
        res = self._call_tool(
            "apply_patch",
            {
                "project_dir": str(self.project),
                "file_path": "src/ui/screen_new.py",
                "create_content": new_screen,
            },
        )
        self.assertTrue(res["ok"], res)
        dup_warns = [w for w in res["warnings"] if w["rule_id"] == "code-reuse-duplicate"]
        self.assertEqual(dup_warns, [], f"IDF should suppress ubiquitous boilerplate, got: {dup_warns}")

        # check_duplicates=False must NOT stamp Quality Gate by default when duplicate_check.enabled=True
        skipped = self._call_tool(
            "check_compliance",
            {"project_dir": str(self.project), "files": ["src/ui/screen_new.py"], "check_duplicates": False},
        )
        self.assertTrue(skipped["ok"])
        self.assertFalse(skipped["quality_gate_stamped"])
        self.assertTrue(skipped.get("quality_gate_note"))
        gate = QualityGateStore(state_dir=self.state_dir).check(str(self.project), skipped["quality_gate_fingerprint"])
        self.assertFalse(gate["compliance_verified"])

        # Enabling allow_skip_in_gate=True in policy permits stamping with check_duplicates=False
        policy_path = self.project / ".mcp-policy.json"
        pol = json.loads(policy_path.read_text(encoding="utf-8"))
        pol.setdefault("duplicate_check", {})["allow_skip_in_gate"] = True
        policy_path.write_text(json.dumps(pol, indent=2), encoding="utf-8")
        allowed = self._call_tool(
            "check_compliance",
            {"project_dir": str(self.project), "files": ["src/ui/screen_new.py"], "check_duplicates": False},
        )
        self.assertTrue(allowed["ok"])
        gate2 = QualityGateStore(state_dir=self.state_dir).check(str(self.project), allowed["quality_gate_fingerprint"])
        self.assertTrue(gate2["compliance_verified"])

    def test_exclude_globs_promote_lesson_and_reusable_hints_on_new_file(self) -> None:
        # 1. Record a bug lesson and promote it with exclude_globs
        rec = self._call_tool(
            "record_bug_lesson",
            {
                "project_dir": str(self.project),
                "title": "Avoid print debug calls in UI",
                "symptom": "Debug print leaks to stdout",
                "root_cause": "Forgot to replace print() with structured logger",
                "instead_do": "Use logger.info() instead of print()",
                "file_anchors": ["src/ui/view.py"],
            },
        )
        self.assertTrue(rec["ok"], rec)
        promo = self._call_tool(
            "promote_lesson_to_policy",
            {
                "project_dir": str(self.project),
                "lesson_id": rec["lesson"]["lesson_id"],
                "anti_pattern_regex": r"\bdebug_leak\s*\(",
                "bad_example": "debug_leak('hi')",
                "good_example": "logger.info('hi')",
                "file_globs": ["src/ui/**/*.py"],
                "exclude_globs": ["src/ui/legacy_*.py"],
                "severity": "error",
            },
        )
        self.assertTrue(promo["ok"], promo)
        self.assertEqual(promo["added_rule"]["exclude_globs"], ["src/ui/legacy_*.py"])

        # Blocked in normal UI file, allowed in excluded legacy file
        blocked = self._call_tool(
            "apply_patch",
            {
                "project_dir": str(self.project),
                "file_path": "src/ui/normal.py",
                "create_content": "def f():\n    debug_leak('x')\n",
                "check_duplicates": False,
            },
        )
        self.assertFalse(blocked["ok"])
        allowed = self._call_tool(
            "apply_patch",
            {
                "project_dir": str(self.project),
                "file_path": "src/ui/legacy_compat.py",
                "create_content": "def f():\n    debug_leak('x')\n",
                "check_duplicates": False,
            },
        )
        self.assertTrue(allowed["ok"], allowed)

        # 2. Creating a new file whose name matches an existing reusable helper surfaces reusable_hints
        hint_res = self._call_tool(
            "apply_patch",
            {
                "project_dir": str(self.project),
                "file_path": "src/ui/MoneyFormatter.py",
                "create_content": "def render_label(v: str) -> str:\n    return v.strip()\n",
                "check_duplicates": False,
            },
        )
        self.assertTrue(hint_res["ok"], hint_res)
        hint_files = [h["file"] for h in hint_res.get("reusable_hints") or []]
        self.assertIn("src/utils/money.py", hint_files)

    def test_declarative_repo_checks_with_when_globs(self) -> None:
        checker = self.project / "scripts" / "check_ui.py"
        checker.parent.mkdir(parents=True, exist_ok=True)
        checker.write_text("import sys\nprint('UI CHECK FAILED', file=sys.stderr)\nsys.exit(1)\n", encoding="utf-8")

        policy_path = self.project / ".mcp-policy.json"
        pol = json.loads(policy_path.read_text(encoding="utf-8"))
        pol["repo_checks"] = [
            {
                "id": "ui-custom-check",
                "command": ["python3", "scripts/check_ui.py"],
                "when_globs": ["src/ui/**/*.py"],
                "severity": "error",
            }
        ]
        policy_path.write_text(json.dumps(pol, indent=2), encoding="utf-8")

        # Non-matching file does not trigger ui-custom-check
        res_skip = self._call_tool(
            "check_compliance",
            {"project_dir": str(self.project), "files": ["src/utils/money.py"]},
        )
        self.assertTrue(res_skip["ok"], res_skip)
        self.assertEqual(res_skip["repo_rules"]["checks"], [])

        # Matching UI file triggers ui-custom-check and fails compliance
        res_fail = self._call_tool(
            "check_compliance",
            {"project_dir": str(self.project), "files": ["src/ui/view.py"]},
        )
        self.assertFalse(res_fail["ok"])
        self.assertEqual(len(res_fail["repo_rules"]["checks"]), 1)
        self.assertEqual(res_fail["repo_rules"]["checks"][0]["id"], "ui-custom-check")
        self.assertFalse(res_fail["repo_rules"]["checks"][0]["passed"])


if __name__ == "__main__":
    unittest.main()
