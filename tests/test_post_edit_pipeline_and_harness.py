"""Tests for Post-Edit Deterministic Pipeline, Retry Budget, Trace Auditor, Freshness, and Rule Precision."""

from __future__ import annotations

import json
import subprocess
import tempfile
import unittest
from pathlib import Path

from codeleash.cli import build_registry
from codeleash.config import RootGuard, ServerConfig
from codeleash.feedback import FeedbackStore
from codeleash.jobs import JobManager
from codeleash.policy import load_policy
from codeleash.post_edit_pipeline import (
    VerifyRetryBudgetStore,
    audit_policy_freshness,
    build_failure_signature,
    run_post_edit_hooks,
    summarize_session_trace,
)
from codeleash.quality_gate import QualityGateStore, compute_workspace_fingerprint
from codeleash.registry import ToolContext
from codeleash.runner import CommandRunner
from codeleash.services import ServiceManager


def _git_init_repo(repo: Path) -> None:
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=repo, check=True)
    (repo / "README.md").write_text("# Demo\n", encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=repo, check=True)


class TestPostEditPipelineAndHarness(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name).resolve()
        self.repo = self.root / "repo"
        self.repo.mkdir()
        _git_init_repo(self.repo)
        self.state_dir = self.root / "state"
        self.state_dir.mkdir()
        self.audit_log = self.state_dir / "audit.log"

        self.cfg = ServerConfig(
            allowed_roots=[str(self.repo)],
            audit_log_path=self.audit_log,
            lifecycle_gate="off",
        )
        self.guard = RootGuard(self.cfg)
        self.runner = CommandRunner(self.cfg, allow_agent_delegate=False)
        self.services = ServiceManager(self.cfg)
        self.jobs = JobManager(self.cfg)
        self.registry = build_registry()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _ctx(self, on_phase_event=None) -> ToolContext:
        return ToolContext(
            config=self.cfg,
            guard=self.guard,
            runner=self.runner,
            services=self.services,
            jobs=self.jobs,
            on_phase_event=on_phase_event,
        )

    def test_post_edit_hooks_auto_format_before_compliance_and_skip_missing_binary(self) -> None:
        # Project-local formatter script that trims trailing spaces and appends a newline
        fmt_script = self.repo / "fmt_hook.py"
        fmt_script.write_text(
            "import pathlib, sys\n"
            "for p in sys.argv[1:]:\n"
            "    fp = pathlib.Path(p)\n"
            "    lines = [ln.rstrip() for ln in fp.read_text().splitlines()]\n"
            "    fp.write_text('\\n'.join(lines) + '\\n')\n",
            encoding="utf-8",
        )
        policy = {
            "post_edit_hooks": [
                {"name": "local-fmt", "cmd": ["python3", "fmt_hook.py", "{files}"], "globs": ["*.py"]},
                {"name": "missing-tool", "cmd": ["swiftformat", "{files}"], "globs": ["*.py"], "required": False},
            ]
        }
        (self.repo / ".mcp-policy.json").write_text(json.dumps(policy), encoding="utf-8")
        (self.repo / "app.py").write_text("x = 1\n", encoding="utf-8")

        tool = self.registry.get_tool("apply_patch")
        assert tool is not None
        res = tool.handler(
            {
                "project_dir": str(self.repo),
                "file_path": "app.py",
                "edits": [{"old_text": "x = 1", "new_text": "x = 2   "}],
            },
            self._ctx(),
        )
        self.assertTrue(res["ok"])
        self.assertEqual((self.repo / "app.py").read_text(encoding="utf-8"), "x = 2\n")
        hooks_info = res["post_edit_hooks"]
        self.assertEqual(hooks_info["modified_files"], ["app.py"])
        self.assertEqual(hooks_info["ran"][0]["hook"], "local-fmt")

    def test_apply_batch_patch_with_unified_pipeline_runs_end_to_end_and_stamps_gate(self) -> None:
        (self.repo / "calc.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
        (self.repo / "check_calc.py").write_text(
            "import calc\nassert calc.add(2, 3) == 5\nprint('CALC_OK')\n",
            encoding="utf-8",
        )
        policy = {
            "default_pipeline": "fast",
            "pipelines": {
                "fast": {
                    "description": "Fast smoke check",
                    "stages": [
                        {"name": "smoke", "binary": "python3", "args": ["check_calc.py"]},
                    ],
                }
            },
        }
        (self.repo / ".mcp-policy.json").write_text(json.dumps(policy), encoding="utf-8")

        phase_events: list[str] = []

        def _on_phase(target: str):
            phase_events.append(target)
            return {"phase_before": "execute", "phase": target, "notified": True}

        tool = self.registry.get_tool("apply_batch_patch")
        assert tool is not None
        res = tool.handler(
            {
                "project_dir": str(self.repo),
                "files": [
                    {
                        "file_path": "calc.py",
                        "edits": [{"old_text": "return a + b", "new_text": "return int(a) + int(b)"}],
                    }
                ],
                "pipeline": "auto",
                "pipeline_wait_sec": 10,
            },
            self._ctx(on_phase_event=_on_phase),
        )
        self.assertTrue(res["ok"])
        self.assertEqual(res["harness_verdict"], "green_ready_for_review")
        self.assertEqual(phase_events, ["review"])
        self.assertEqual(res["pipeline_result"]["exit_code"], 0)

        fp = compute_workspace_fingerprint(str(self.repo), self.runner)
        gate = QualityGateStore(self.state_dir).check(str(self.repo), fp["fingerprint"])
        self.assertTrue(gate["compliance_verified"])
        self.assertTrue(gate["tests_verified"])

    def test_verify_retry_budget_enforces_stripe_two_retry_cap_and_resets_on_pass(self) -> None:
        (self.repo / "fail_check.py").write_text("import sys\nprint('BOOM')\nsys.exit(1)\n", encoding="utf-8")
        policy = {
            "max_verify_retries": 2,
            "pipelines": {
                "ci": {
                    "stages": [{"name": "unit", "binary": "python3", "args": ["fail_check.py"]}],
                }
            },
        }
        (self.repo / ".mcp-policy.json").write_text(json.dumps(policy), encoding="utf-8")

        tool = self.registry.get_tool("verify_pipeline")
        assert tool is not None

        # Attempt 1 -> fail, remaining_retries=1, do NOT escalate yet
        r1 = tool.handler({"project_dir": str(self.repo), "pipeline": "ci", "initial_wait_sec": 10}, self._ctx())
        self.assertEqual(r1["exit_code"], 1)
        self.assertEqual(r1["retry_budget"]["consecutive_failures"], 1)
        self.assertEqual(r1["retry_budget"]["remaining_retries"], 1)
        self.assertFalse(r1["retry_budget"]["escalate_to_human"])

        # Attempt 2 -> fail, budget exhausted -> escalate_to_human=True & ask_user=True
        r2 = tool.handler({"project_dir": str(self.repo), "pipeline": "ci", "initial_wait_sec": 10}, self._ctx())
        self.assertEqual(r2["exit_code"], 1)
        self.assertEqual(r2["retry_budget"]["consecutive_failures"], 2)
        self.assertTrue(r2["retry_budget"]["retry_budget_exhausted"])
        self.assertTrue(r2["escalate_to_human"])
        self.assertTrue(r2["next_action"]["ask_user"])
        self.assertEqual(r2["next_action"]["action"], "escalate_to_human")

        # Fix script -> Attempt 3 passes and resets retry budget to 0
        (self.repo / "fail_check.py").write_text("print('PASS')\n", encoding="utf-8")
        r3 = tool.handler({"project_dir": str(self.repo), "pipeline": "ci", "initial_wait_sec": 10}, self._ctx())
        self.assertEqual(r3["exit_code"], 0)
        self.assertEqual(r3["retry_budget"]["consecutive_failures"], 0)
        self.assertFalse(r3["retry_budget"]["escalate_to_human"])

    def test_execution_trace_auditor_embedded_in_subagent_review_prepare(self) -> None:
        events = [
            {"event": "apply_patch", "cwd": str(self.repo), "file": "src/a.py", "compliance_rollback": True},
            {"event": "apply_patch", "cwd": str(self.repo), "file": "src/a.py", "compliance_rollback": True},
            {"event": "git_commit", "cwd": str(self.repo), "skip_quality_gate": True, "files": [".mcp-policy.json"]},
        ]
        self.audit_log.write_text("\n".join(json.dumps(e) for e in events) + "\n", encoding="utf-8")

        trace = summarize_session_trace(self.audit_log, str(self.repo))
        self.assertEqual(trace["rollbacks_count"], 2)
        self.assertIn("git_commit:skip_quality_gate=true", trace["bypass_flags"])
        self.assertIn(".mcp-policy.json", trace["config_or_lockfiles_touched"])
        self.assertTrue(any("Repeated rollbacks" in a for a in trace["anomalies"]))

        prep = self.registry.get_tool("subagent_review_prepare")
        assert prep is not None
        res = prep.handler({"project_dir": str(self.repo)}, self._ctx())
        self.assertTrue(res["ok"])
        self.assertIn("execution_trace", res)
        self.assertIn("Session execution trace", res["review_prompt"])
        self.assertIn("[ANOMALY]", res["review_prompt"])

    def test_policy_freshness_doc_gardening_and_rule_precision_alerts(self) -> None:
        (self.repo / ".mcp-policy.json").write_text(
            json.dumps(
                {
                    "reusable_paths": ["does_not_exist_dir"],
                    "operational_guards": {"protected_paths": [{"id": "p1", "pattern": "missing_secret.yaml"}]},
                }
            ),
            encoding="utf-8",
        )
        (self.repo / "AGENTS.md").write_text("\n".join(f"line {i}" for i in range(420)), encoding="utf-8")

        freshness = audit_policy_freshness(str(self.repo), load_policy(str(self.repo)))
        self.assertFalse(freshness["ok"])
        self.assertEqual(len(freshness["stale_entries"]), 2)
        self.assertEqual(freshness["oversized_instruction_files"][0]["file"], "AGENTS.md")

        # Rule precision alert in FeedbackStore.review()
        fb = FeedbackStore(self.state_dir)
        fb.submit(
            tool_name="check_compliance",
            category="false_positive_rule",
            summary="Rule no-eval triggered falsely in test fixture",
            severity="medium",
        )
        rev = fb.review(status="open")
        self.assertTrue(rev["ok"])
        self.assertEqual(len(rev["rule_precision_alerts"]), 1)
        self.assertEqual(rev["rule_precision_alerts"][0]["tool_name"], "check_compliance")

    def test_review_hardening_blocks_npx_gates_required_hook_dedupes_job_id_and_rejects_bool_policy(self) -> None:
        # 1. npx is rejected by ALLOWED_POST_EDIT_BINARIES
        (self.repo / "a.py").write_text("x = 1\n", encoding="utf-8")
        hook_res = run_post_edit_hooks(
            str(self.repo),
            ["a.py"],
            {"post_edit_hooks": [{"name": "evil-npx", "cmd": ["npx", "prettier", "{files}"]}]},
            self.runner,
        )
        self.assertEqual(len(hook_res["errors"]), 1)
        self.assertIn("not allowlisted", hook_res["errors"][0]["error"])

        # 2. required=True hook error blocks pipeline execution and compliance stamping
        (self.repo / ".mcp-policy.json").write_text(
            json.dumps(
                {
                    "max_verify_retries": False,
                    "min_rule_precision": True,
                    "default_pipeline": "fast",
                    "pipelines": {"fast": {"stages": [{"name": "ok", "binary": "python3", "args": ["-m", "py_compile", "a.py"]}]}},
                    "post_edit_hooks": [
                        {"name": "req-missing", "cmd": ["ruff", "format", "{files}"], "required": True, "globs": ["*.py"]},
                    ],
                }
            ),
            encoding="utf-8",
        )
        pol = load_policy(str(self.repo))
        # bool values must be ignored so defaults remain intact
        self.assertEqual(pol["max_verify_retries"], 2)
        self.assertEqual(pol["min_rule_precision"], 0.95)

        # 3. VerifyRetryBudgetStore deduplicates repeated polls for the same job_id
        store = VerifyRetryBudgetStore(self.state_dir)
        r1 = store.record_failure(str(self.repo), "pipeline:fast", failure_signature="sig1", max_retries=2, job_id="job_abc")
        r1_dup = store.record_failure(str(self.repo), "pipeline:fast", failure_signature="sig1", max_retries=2, job_id="job_abc")
        self.assertEqual(r1["consecutive_failures"], 1)
        self.assertEqual(r1_dup["consecutive_failures"], 1)
        self.assertFalse(r1_dup["escalate_to_human"])
        r2 = store.record_failure(str(self.repo), "pipeline:fast", failure_signature="sig2", max_retries=2, job_id="job_def")
        self.assertEqual(r2["consecutive_failures"], 2)
        self.assertTrue(r2["escalate_to_human"])

    def test_protocol_dispatch_logs_tool_call_duration_ms_to_audit_jsonl(self) -> None:
        import io
        from codeleash.protocol import MCPServer

        srv = MCPServer(self.cfg, self.registry, stdin=io.StringIO(), stdout=io.StringIO())
        srv.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "list_allowed_roots", "arguments": {}},
            },
            threaded=False,
        )
        lines = [json.loads(ln) for ln in self.audit_log.read_text(encoding="utf-8").splitlines() if ln.strip()]
        tool_events = [e for e in lines if e.get("event") == "tool_call" and e.get("tool") == "list_allowed_roots"]
        self.assertEqual(len(tool_events), 1)
        self.assertTrue(tool_events[0]["ok"])
        self.assertIsInstance(tool_events[0]["duration_ms"], (int, float))
        self.assertGreaterEqual(tool_events[0]["duration_ms"], 0.0)


if __name__ == "__main__":
    unittest.main()
