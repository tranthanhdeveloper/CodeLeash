"""Unit tests for Product/Ops Governance v2 Hardening (P0-A, P0-B, P1-A, P1-B, P2)."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from codeleash import __version__
from codeleash.agent import compute_agent_code_fingerprint, detect_agent_drift
from codeleash.cli import build_diagnostics_report
from codeleash.config import RootGuard, ServerConfig
from codeleash.policy import default_policy, evaluate_product_ops_policy, load_policy
from codeleash.quality_gate import QualityGateStore
from codeleash.reloader import reload_code_modules
from codeleash.runner import CommandRunner
from codeleash.registry import ToolContext
from codeleash.tools.reload import _handle_reload_server
from codeleash.tools.repo_context import _collect_untracked_review_blocks
from codeleash.tools.workflow import _handle_critique_record, _handle_spec_upsert
from codeleash.workflow import WorkflowStore


def _make_ctx(root: Path, state_dir: Path) -> ToolContext:
    resolved_root = root.resolve()
    cfg = ServerConfig(
        allowed_roots=[str(resolved_root)],
        max_timeout_sec=30,
        audit_log_path=state_dir / "audit.jsonl",
    )
    guard = RootGuard(cfg)
    runner = CommandRunner(cfg)
    return ToolContext(config=cfg, guard=guard, runner=runner, services=None)


class TestPolicyDrivenProductOpsGate(unittest.TestCase):
    """P0-A: Policy-driven Product/Ops Gate in .mcp-policy.json."""

    def test_evaluate_policy_disabled_by_default(self) -> None:
        pol = default_policy()
        res = evaluate_product_ops_policy(pol, branch="feat/payments", changed_files=["site/index.html"])
        self.assertFalse(res["enabled"])
        self.assertFalse(res["require_product_ops_rubric"])
        self.assertFalse(res["require_spec_product_fields"])
        self.assertFalse(res["require_visual_verification"])

    def test_evaluate_policy_branch_and_visual_path_triggers(self) -> None:
        pol = default_policy()
        pol["product_ops_governance"] = {
            "enabled": True,
            "require_rubric_on_branches": ["feat/*", "release/*"],
            "require_rubric_on_paths": ["src/billing/**"],
            "require_spec_product_fields": True,
            "require_visual_verification_on_paths": ["site/**", "src/ui/*.tsx"],
        }
        res_feat = evaluate_product_ops_policy(
            pol,
            branch="feat/checkout",
            changed_files=["site/index.html", "src/core.py"],
        )
        self.assertTrue(res_feat["enabled"])
        self.assertTrue(res_feat["require_product_ops_rubric"])
        self.assertTrue(res_feat["require_spec_product_fields"])
        self.assertTrue(res_feat["require_visual_verification"])
        self.assertIn("site/index.html", res_feat["matched_visual_paths"])

        res_fix = evaluate_product_ops_policy(
            pol,
            branch="fix/typo",
            changed_files=["README.md"],
        )
        self.assertFalse(res_fix["require_product_ops_rubric"])
        self.assertFalse(res_fix["require_visual_verification"])

        res_path = evaluate_product_ops_policy(
            pol,
            branch="fix/billing-tax",
            changed_files=["src/billing/invoice.py"],
        )
        self.assertTrue(res_path["require_product_ops_rubric"])

    def test_policy_auto_enforces_critique_rubric_and_spec_fields(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "repo"
            state_dir = Path(td) / "state"
            root.mkdir()
            (root / ".mcp-policy.json").write_text(
                json.dumps(
                    {
                        "version": "1.0",
                        "product_ops_governance": {
                            "enabled": True,
                            "require_rubric_on_branches": ["feat/*"],
                            "require_spec_product_fields": True,
                        },
                    }
                ),
                encoding="utf-8",
            )
            ctx = _make_ctx(root, state_dir)

            with mock.patch("codeleash.tools.workflow._detect_git_branch", return_value="feat/new-flow"):
                spec_blocked = _handle_spec_upsert(
                    {
                        "project_dir": str(root),
                        "conversation_id": "conv_p0a",
                        "problem_statement": "Add checkout flow",
                        "acceptance_criteria": [{"id": "AC-1", "title": "Payment succeeds"}],
                        "status": "approved",
                    },
                    ctx,
                )
                self.assertFalse(spec_blocked["ok"])
                self.assertTrue(spec_blocked.get("blocked"))
                self.assertIn("customer_value", spec_blocked.get("missing_product_fields", []))
                self.assertIn("owner_outcome", spec_blocked.get("missing_product_fields", []))

                spec_ok = _handle_spec_upsert(
                    {
                        "project_dir": str(root),
                        "conversation_id": "conv_p0a",
                        "problem_statement": "Add checkout flow",
                        "customer_value": "Faster 1-click checkout",
                        "owner_outcome": "Increase conversion by 10%",
                        "acceptance_criteria": [{"id": "AC-1", "title": "Payment succeeds"}],
                        "status": "approved",
                    },
                    ctx,
                )
                self.assertTrue(spec_ok["ok"])

                crit_blocked = _handle_critique_record(
                    {
                        "project_dir": str(root),
                        "conversation_id": "conv_p0a",
                        "summary": "Looks fine",
                        "decision": "approved",
                    },
                    ctx,
                )
                self.assertFalse(crit_blocked["ok"])
                self.assertTrue(crit_blocked.get("blocked"))
                self.assertIn("product_alignment_notes", crit_blocked.get("missing_rubric_fields", []))

    def test_repo_dogfoods_product_ops_policy(self) -> None:
        repo_root = Path(__file__).resolve().parents[1]
        pol = load_policy(str(repo_root))
        gov = pol.get("product_ops_governance") or {}
        self.assertTrue(gov.get("enabled"))
        self.assertIn("feat/*", gov.get("require_rubric_on_branches") or [])


class TestLaunchAgentDriftDetection(unittest.TestCase):
    """P0-B: LaunchAgent code fingerprint & drift detection."""

    def test_compute_fingerprint_changes_when_runtime_file_changes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            pkg = Path(td)
            for name in ("agent.py", "runner.py", "jobs.py", "config.py"):
                (pkg / name).write_text(f"# {name} v1\n", encoding="utf-8")
            fp1 = compute_agent_code_fingerprint(pkg)
            self.assertEqual(len(fp1), 16)
            (pkg / "agent.py").write_text("# agent.py v2\n", encoding="utf-8")
            fp2 = compute_agent_code_fingerprint(pkg)
            self.assertNotEqual(fp1, fp2)

    def test_detect_agent_drift_scenarios(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            pkg = Path(td)
            for name in ("agent.py", "runner.py", "jobs.py", "config.py"):
                (pkg / name).write_text(f"# {name}\n", encoding="utf-8")
            disk_fp = compute_agent_code_fingerprint(pkg)
            cfg = ServerConfig(allowed_roots=[str(pkg)])

            clean = detect_agent_drift(
                cfg,
                health={"reachable": True, "ok": True, "version": __version__, "code_fingerprint": disk_fp, "allowed_roots": [str(pkg)]},
                pkg_dir=pkg,
            )
            self.assertFalse(clean["drift_detected"])

            drifted = detect_agent_drift(
                cfg,
                health={"reachable": True, "ok": True, "version": __version__, "code_fingerprint": "deadbeef00000000", "allowed_roots": [str(pkg)]},
                pkg_dir=pkg,
            )
            self.assertTrue(drifted["drift_detected"])
            self.assertTrue(drifted["code_fingerprint_mismatch"])
            self.assertIn("install_mac.sh", drifted["remediation"])

            legacy = detect_agent_drift(
                cfg,
                health={"reachable": True, "ok": True, "version": __version__, "allowed_roots": [str(pkg)]},
                pkg_dir=pkg,
            )
            self.assertTrue(legacy["drift_detected"])
            self.assertTrue(legacy["code_fingerprint_mismatch"])

            roots_diff = detect_agent_drift(
                cfg,
                health={"reachable": True, "ok": True, "version": __version__, "code_fingerprint": disk_fp, "allowed_roots": []},
                pkg_dir=pkg,
            )
            self.assertTrue(roots_diff["drift_detected"])
            self.assertTrue(roots_diff["roots_mismatch"])

    def test_diagnostics_and_reload_surface_drift(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "repo"
            state_dir = Path(td) / "state"
            root.mkdir()
            ctx = _make_ctx(root, state_dir)

            fake_health = {
                "reachable": True,
                "ok": True,
                "version": __version__,
                "code_fingerprint": "0000000000000000",
                "allowed_roots": [str(root)],
            }
            with mock.patch("codeleash.cli.check_agent_health", return_value=fake_health):
                diag, _ = build_diagnostics_report(ctx.config)
            self.assertTrue(diag["agent"]["drift_detected"])
            self.assertEqual(diag["likely_source"], "stale_daemon")

            ctx.on_reload = lambda **kw: {"ok": True, "reloaded_modules": ["codeleash.policy"]}
            with mock.patch("codeleash.agent.detect_agent_drift", return_value={"reachable": True, "drift_detected": True, "reasons": ["fingerprint mismatch"], "remediation": "Run bash scripts/install_mac.sh"}):
                res = _handle_reload_server({}, ctx)
            self.assertTrue(res["ok"])
            self.assertTrue(res["launch_agent_drift"])
            self.assertIn("install_mac.sh", res.get("warning", ""))


class TestSmartDiffBudgeting(unittest.TestCase):
    """P1-A: Smart diff budgeting & omitted-tail structural symbol outlines."""

    def test_untracked_large_file_includes_omitted_tail_outline(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "repo"
            state_dir = Path(td) / "state"
            root.mkdir()
            lines = ["# header comment\n" for _ in range(120)]
            lines.append("\ndef alpha_early_fn(x: int) -> int:\n    return x + 1\n")
            lines.extend(["# padding line for truncation test\n" for _ in range(250)])
            lines.append("\ndef omega_tail_fn(y: str) -> str:\n    return y.strip()\n")
            (root / "big_module.py").write_text("".join(lines), encoding="utf-8")

            ctx = _make_ctx(root, state_dir)
            blocks, skipped, trunc = _collect_untracked_review_blocks(
                str(root),
                ["big_module.py"],
                ctx,
                max_file_chars=2500,
                max_total_untracked_chars=10000,
            )
            self.assertEqual(skipped, [])
            self.assertEqual(len(blocks), 1)
            self.assertEqual(len(trunc), 1)
            self.assertEqual(trunc[0]["file"], "big_module.py")
            self.assertTrue(any("omega_tail_fn" in sym for sym in trunc[0]["omitted_symbols"]))
            self.assertIn("omega_tail_fn", blocks[0])


class TestVisualVerificationQualityGate(unittest.TestCase):
    """P1-B: visual_verified Quality Gate stamp & acceptance_verify enforcement."""

    def test_quality_gate_requires_visual_stamp_when_enabled(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "repo"
            state_dir = Path(td) / "state"
            root.mkdir()
            qg = QualityGateStore(state_dir=state_dir)
            fp = "abc123fingerprint"
            qg.record(project_dir=str(root), kind="compliance", fingerprint=fp, passed=True, detail="ok")
            qg.record(project_dir=str(root), kind="verify", fingerprint=fp, passed=True, detail="ok")

            without_req = qg.check(str(root), fp, require_visual_verification=False)
            self.assertTrue(without_req["ready_to_push"])

            with_req = qg.check(str(root), fp, require_visual_verification=True)
            self.assertFalse(with_req["ready_to_push"])
            self.assertIn("visual_verification", with_req["missing_checks"])
            self.assertTrue(with_req["visual_verification_required"])
            self.assertFalse(with_req["visual_verified"])

            # Acceptance gate must also block when visual_verification_required is true and visual_verified is false
            store = WorkflowStore(state_dir=state_dir)
            store.upsert_spec(
                project_dir=str(root),
                conversation_id="conv_vis",
                problem_statement="UI redesign",
                acceptance_criteria=[{"id": "AC-1", "title": "Button aligns", "status": "verified"}],
                status="approved",
            )
            acc_blocked = store.verify_acceptance(
                project_dir=str(root),
                conversation_id="conv_vis",
                gate_status=with_req,
            )
            self.assertFalse(acc_blocked["ok"])
            self.assertIn("visual_verified", acc_blocked["quality_gate_missing"])

            # Recording visual_verified unblocks both Quality Gate and Acceptance Gate
            qg.record(project_dir=str(root), kind="visual_verified", fingerprint=fp, passed=True, detail="screenshot ok")
            after_visual = qg.check(str(root), fp, require_visual_verification=True)
            self.assertTrue(after_visual["ready_to_push"])
            self.assertTrue(after_visual["visual_verified"])

            acc_pass = store.verify_acceptance(
                project_dir=str(root),
                conversation_id="conv_vis",
                gate_status=after_visual,
            )
            self.assertTrue(acc_pass["ok"])


class TestMonolithModularizationCompatibility(unittest.TestCase):
    """P2: Backward-compatible re-exports & hot reload across split modules."""

    def test_backward_compatible_imports_and_hot_reload(self) -> None:
        from codeleash import repo_context, workflow
        from codeleash.tools import workflow as tools_workflow

        for sym in ("RepoMemoryStore", "compile_repo_context", "evaluate_operational_guards", "load_product_charter"):
            self.assertTrue(hasattr(repo_context, sym), f"Missing re-export repo_context.{sym}")
        for sym in ("WorkflowStore", "WORKFLOW_TEMPLATES", "validate_dag_dependencies", "compute_ready_ids", "evaluate_done_when"):
            self.assertTrue(hasattr(workflow, sym), f"Missing re-export workflow.{sym}")
        for sym in ("register", "_handle_spec_upsert", "_handle_critique_record", "_handle_acceptance_verify"):
            self.assertTrue(hasattr(tools_workflow, sym), f"Missing re-export tools.workflow.{sym}")

        reloaded, registry = reload_code_modules()
        for mod in (
            "codeleash.repo_context_compiler",
            "codeleash.repo_context_guards",
            "codeleash.repo_context",
            "codeleash.workflow_schema",
            "codeleash.workflow_conversations",
            "codeleash.workflow_tasks",
            "codeleash.workflow_governance",
            "codeleash.workflow",
            "codeleash.tools._workflow_plan",
            "codeleash.tools._workflow_schemas",
            "codeleash.tools.workflow",
        ):
            self.assertIn(mod, reloaded)
        self.assertGreater(len(registry.list_tools()), 40)


if __name__ == "__main__":
    unittest.main()
