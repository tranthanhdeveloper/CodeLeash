"""Unit tests for Token Savings Meter (Phase 1) and A/B Benchmark Harness (Phase 2)."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = REPO_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from types import SimpleNamespace

from codeleash import dashboard_ui, profiles, reloader, token_meter  # noqa: E402
from codeleash.registry import Registry  # noqa: E402
from codeleash.tools import feedback as feedback_tools  # noqa: E402


class TestTokenMeterPhase1(unittest.TestCase):
    """AC-1 & AC-2: Direct metering, rework separation, Claude logs, MCP tool & dashboard."""

    def test_measure_tool_call_savings_all_direct_categories(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            big_file = tmp_path / "big.py"
            big_file.write_text("x = 1\n" * 2000, encoding="utf-8")  # 12,000 bytes
            log_file = tmp_path / "job.log"
            log_file.write_text("line\n" * 4000, encoding="utf-8")  # 20,000 bytes

            # 1. get_file_outline vs full file
            m_outline = token_meter.measure_tool_call_savings(
                "get_file_outline",
                {"file_path": str(big_file)},
                {"ok": True, "symbols": []},
                response_bytes=800,
                active_schema_bytes=12000,
                full_schema_bytes=40000,
            )
            self.assertEqual(m_outline["saving_category"], "outline")
            self.assertEqual(m_outline["baseline_bytes"], 12000)
            self.assertEqual(m_outline["direct_saved_tokens"], token_meter.estimate_tokens(11200))
            self.assertEqual(m_outline["schema_saved_tokens"], token_meter.estimate_tokens(28000))
            self.assertNotIn("avoided_rework_event", m_outline)

            # 2. scoped read_file vs full file
            m_read = token_meter.measure_tool_call_savings(
                "read_file",
                {"file_path": str(big_file), "start_line": 1, "end_line": 20},
                {"ok": True, "file_size_bytes": 12000},
                response_bytes=400,
            )
            self.assertEqual(m_read["saving_category"], "scoped_read")
            self.assertEqual(m_read["direct_saved_tokens"], token_meter.estimate_tokens(11600))

            # 3. job_status log compression
            m_log = token_meter.measure_tool_call_savings(
                "job_status",
                {"job_id": "j1"},
                {"ok": True, "log_path": str(log_file)},
                response_bytes=1200,
            )
            self.assertEqual(m_log["saving_category"], "log_compression")
            self.assertEqual(m_log["baseline_bytes"], 20000)
            self.assertEqual(m_log["direct_saved_tokens"], token_meter.estimate_tokens(18800))

            # 4. diff_filter
            m_diff = token_meter.measure_tool_call_savings(
                "github_pr_diff",
                {"pr_number": 4},
                {"ok": True, "raw_diff_bytes": 16000},
                response_bytes=2000,
            )
            self.assertEqual(m_diff["saving_category"], "diff_filter")
            self.assertEqual(m_diff["direct_saved_tokens"], token_meter.estimate_tokens(14000))

            # 5. avoided_rework events are strictly tagged separately
            m_rb = token_meter.measure_tool_call_savings(
                "apply_patch",
                {"file_path": str(big_file)},
                {"ok": False, "rolled_back": True},
                response_bytes=500,
            )
            self.assertEqual(m_rb["direct_saved_tokens"], 0)
            self.assertEqual(m_rb["avoided_rework_event"], "atomic_rollback")

            m_guard = token_meter.measure_tool_call_savings(
                "git_push",
                {},
                {"ok": False, "error_code": "OPERATIONAL_GUARD_BLOCKED"},
                response_bytes=300,
            )
            self.assertEqual(m_guard["avoided_rework_event"], "guard_block")

    def test_compute_report_strictly_separates_direct_and_rework(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            audit_path = Path(tmp) / "audit.jsonl"
            now = time.time()
            rows = [
                {
                    "event": "tool_call",
                    "ts": now - 60,
                    "project_dir": "/repo/a",
                    "response_bytes": 800,
                    "baseline_bytes": 12800,
                    "direct_saved_tokens": 3000,
                    "schema_saved_tokens": 7000,
                    "saving_category": "outline",
                },
                {
                    "event": "tool_call",
                    "ts": now - 30,
                    "project_dir": "/repo/a",
                    "response_bytes": 400,
                    "baseline_bytes": 400,
                    "direct_saved_tokens": 0,
                    "schema_saved_tokens": 7000,
                    "saving_category": "other",
                    "avoided_rework_event": "atomic_rollback",
                },
                {
                    # Outside 14d window -> ignored
                    "event": "tool_call",
                    "ts": now - (30 * 86400),
                    "project_dir": "/repo/a",
                    "response_bytes": 400,
                    "baseline_bytes": 40400,
                    "direct_saved_tokens": 10000,
                    "schema_saved_tokens": 0,
                    "saving_category": "outline",
                },
            ]
            audit_path.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")

            report = token_meter.compute_token_savings_report(audit_path, window_days=14)
            self.assertTrue(report["ok"])
            dm = report["direct_measured"]
            rw = report["estimated_avoided_rework"]

            self.assertEqual(dm["metered_tool_calls"], 2)
            self.assertEqual(dm["direct_saved_tokens"], 3000)
            self.assertEqual(dm["schema_saved_tokens"], 14000)
            self.assertEqual(dm["total_direct_plus_schema_saved_tokens"], 17000)
            # Rework must NEVER be added to direct_saved_tokens
            self.assertEqual(rw["events_count"], 1)
            self.assertEqual(rw["estimated_saved_tokens"], token_meter.ESTIMATED_TOKENS_PER_AVOIDED_REWORK)

            md = token_meter.render_token_report_markdown(report)
            self.assertIn("Direct Measured Savings", md)
            self.assertIn("Estimated Avoided Rework (Strictly Separate)", md)

    def test_parse_claude_code_logs_with_vs_without_codeleash(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "projects" / "demo-repo"
            root.mkdir(parents=True)
            now_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

            # Session 1: WITH CodeLeash
            with_cl = root / "sess_with_cl.jsonl"
            with_cl.write_text(
                "\n".join(
                    [
                        json.dumps(
                            {
                                "timestamp": now_iso,
                                "cwd": "/Users/dev/demo-repo",
                                "costUSD": 0.025,
                                "message": {
                                    "model": "claude-sonnet-4-5",
                                    "content": [{"type": "tool_use", "name": "mcp__codeleash__get_file_outline"}],
                                    "usage": {
                                        "input_tokens": 1200,
                                        "output_tokens": 300,
                                        "cache_read_input_tokens": 4500,
                                        "cache_creation_input_tokens": 0,
                                    },
                                },
                            }
                        ),
                    ]
                )
                + "\n",
                encoding="utf-8",
            )

            # Session 2: WITHOUT CodeLeash
            without_cl = root / "sess_raw.jsonl"
            without_cl.write_text(
                "\n".join(
                    [
                        json.dumps(
                            {
                                "timestamp": now_iso,
                                "cwd": "/Users/dev/demo-repo",
                                "costUSD": 0.080,
                                "message": {
                                    "model": "claude-sonnet-4-5",
                                    "content": [{"type": "tool_use", "name": "Read"}],
                                    "usage": {
                                        "input_tokens": 9000,
                                        "output_tokens": 1000,
                                        "cache_read_input_tokens": 2000,
                                        "cache_creation_input_tokens": 0,
                                    },
                                },
                            }
                        ),
                    ]
                )
                + "\n",
                encoding="utf-8",
            )

            parsed = token_meter.parse_claude_code_logs(Path(tmp) / "projects", window_days=30)
            self.assertTrue(parsed["available"])
            self.assertEqual(parsed["sessions_scanned"], 2)
            self.assertEqual(parsed["with_codeleash"]["sessions"], 1)
            self.assertEqual(parsed["without_codeleash"]["sessions"], 1)
            self.assertEqual(parsed["with_codeleash"]["total_tokens"], 6000)
            self.assertEqual(parsed["without_codeleash"]["total_tokens"], 12000)
            self.assertIsNotNone(parsed["delta"])
            self.assertEqual(parsed["delta"]["tokens_per_session_delta_pct"], -50.0)
            self.assertEqual(parsed["delta"]["cost_per_session_delta_pct"], -68.75)

    def test_profile_registration_reloader_and_dashboard_ui(self) -> None:
        self.assertEqual(profiles.TOOL_TOOLSETS.get("token_savings_report"), "admin")
        self.assertIn("codeleash.token_meter", reloader._ORDERED_CORE_MODULES)
        reg = Registry()
        feedback_tools.register(reg)
        tool = reg.get_tool("token_savings_report")
        self.assertIsNotNone(tool)
        with tempfile.TemporaryDirectory() as tmp:
            audit_path = Path(tmp) / "audit.jsonl"
            ctx = SimpleNamespace(
                config=SimpleNamespace(audit_log_path=audit_path),
                guard=SimpleNamespace(resolve_dir=lambda p: p),
            )
            res = feedback_tools._handle_token_savings_report(
                {"window_days": 7, "include_claude_logs": False},
                ctx,
            )
            self.assertTrue(res["ok"])
            self.assertIn("direct_measured", res)
            self.assertIn("estimated_avoided_rework", res)
        self.assertIn("Token ROI & Savings", dashboard_ui.DASHBOARD_HTML)
        self.assertIn("Duplicates Caught", dashboard_ui.DASHBOARD_HTML)

    def test_duplicate_code_prevention_metrics(self) -> None:
        # 1. Single-file apply_patch warning
        m_warn = token_meter.measure_tool_call_savings(
            "apply_patch",
            {"file_path": "a.py"},
            {"ok": True, "warnings": [{"rule_id": "code-reuse-duplicate"}, {"rule_id": "max-file-lines"}]},
            response_bytes=400,
        )
        self.assertEqual(m_warn["duplicate_warnings"], 1)
        self.assertNotIn("duplicate_blocks", m_warn)

        # 2. Batch apply_batch_patch warnings_by_file + errors_by_file
        m_batch = token_meter.measure_tool_call_savings(
            "apply_batch_patch",
            {},
            {
                "ok": False,
                "rolled_back": True,
                "warnings_by_file": {"a.py": [{"rule_id": "code-reuse-duplicate"}], "b.py": [{"rule_id": "code-reuse-duplicate"}]},
                "errors_by_file": {"c.py": [{"rule_id": "code-reuse-duplicate"}]},
            },
            response_bytes=600,
        )
        self.assertEqual(m_batch["duplicate_warnings"], 2)
        self.assertEqual(m_batch["duplicate_blocks"], 1)
        self.assertEqual(m_batch["avoided_rework_event"], "atomic_rollback")

        # 3. Proactive find_reusable lookup
        m_reuse = token_meter.measure_tool_call_savings(
            "find_reusable",
            {"query": "estimate_tokens"},
            {"ok": True, "matches": []},
            response_bytes=200,
        )
        self.assertTrue(m_reuse["reusable_lookup"])

        # 4. Aggregate into report & Markdown
        with tempfile.TemporaryDirectory() as tmp:
            audit_path = Path(tmp) / "audit.jsonl"
            now = time.time()
            rows = [
                {"event": "tool_call", "ts": now - 10, "project_dir": "/repo/x", **m_warn},
                {"event": "tool_call", "ts": now - 5, "project_dir": "/repo/x", **m_batch},
                {"event": "tool_call", "ts": now - 2, "project_dir": "/repo/x", **m_reuse},
            ]
            audit_path.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
            report = token_meter.compute_token_savings_report(audit_path, window_days=14)
            dup = report["duplicate_code_prevention"]
            self.assertEqual(dup["duplicate_warnings"], 3)
            self.assertEqual(dup["duplicate_blocks"], 1)
            self.assertEqual(dup["total_duplicates_caught"], 4)
            self.assertEqual(dup["reusable_lookups"], 1)
            self.assertEqual(len(dup["by_repo"]), 1)
            self.assertEqual(dup["by_repo"][0]["total_duplicates_caught"], 4)
            md = token_meter.render_token_report_markdown(report)
            self.assertIn("Duplicate Code Prevention", md)
            self.assertIn("Duplicates Caught:** 4", md)


class TestABTokenBenchmarkPhase2(unittest.TestCase):
    """AC-3: Controlled A/B benchmark harness (--mock, --compare, Antigravity bundle)."""

    def test_mock_benchmark_cli_emits_valid_json_and_markdown(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_json = Path(tmp) / "bench.json"
            out_md = Path(tmp) / "bench.md"
            proc = subprocess.run(
                [
                    sys.executable,
                    str(REPO_ROOT / "scripts" / "ab_token_benchmark.py"),
                    "--mock",
                    "--out-json",
                    str(out_json),
                    "--out-md",
                    str(out_md),
                ],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            payload = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertTrue(payload["ok"])
            self.assertEqual(payload["mode"], "mock")
            comp = payload["comparison"]
            self.assertGreater(comp["saved_tokens"], 0)
            self.assertGreater(comp["saved_pct"], 50.0)
            self.assertEqual(len(comp["per_task"]), 3)
            self.assertIn("CodeLeash A/B Token Benchmark", out_md.read_text(encoding="utf-8"))

    def test_compare_and_antigravity_bundle(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            bundle_dir = tmp_path / "ag_bundle"
            proc_bundle = subprocess.run(
                [
                    sys.executable,
                    str(REPO_ROOT / "scripts" / "ab_token_benchmark.py"),
                    "--client",
                    "antigravity",
                    "--prepare-antigravity-bundle",
                    str(bundle_dir),
                ],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_bundle.returncode, 0, msg=proc_bundle.stderr)
            self.assertTrue((bundle_dir / "prompts.md").is_file())
            arm_a_file = bundle_dir / "arm_a_antigravity.json"
            arm_b_file = bundle_dir / "arm_b_codeleash.json"
            self.assertTrue(arm_a_file.is_file())
            self.assertTrue(arm_b_file.is_file())

            # Populate realistic Antigravity runs and compare via CLI
            arm_a_file.write_text(
                json.dumps(
                    {
                        "runs": [
                            {"task_id": "T1", "total_tokens": 22000, "cost_usd": 0.07, "turns": 5, "passed": True},
                            {"task_id": "T2", "total_tokens": 18000, "cost_usd": 0.06, "turns": 4, "passed": True},
                        ]
                    }
                ),
                encoding="utf-8",
            )
            arm_b_file.write_text(
                json.dumps(
                    {
                        "runs": [
                            {"task_id": "T1", "total_tokens": 9000, "cost_usd": 0.03, "turns": 2, "passed": True},
                            {"task_id": "T2", "total_tokens": 7000, "cost_usd": 0.02, "turns": 2, "passed": True},
                        ]
                    }
                ),
                encoding="utf-8",
            )

            out_json = tmp_path / "cmp.json"
            proc_cmp = subprocess.run(
                [
                    sys.executable,
                    str(REPO_ROOT / "scripts" / "ab_token_benchmark.py"),
                    "--client",
                    "antigravity",
                    "--compare",
                    str(arm_a_file),
                    str(arm_b_file),
                    "--out-json",
                    str(out_json),
                ],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_cmp.returncode, 0, msg=proc_cmp.stderr)
            cmp_data = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertEqual(cmp_data["comparison"]["saved_tokens"], 24000)
            self.assertEqual(cmp_data["comparison"]["saved_pct"], 60.0)


if __name__ == "__main__":
    unittest.main()
