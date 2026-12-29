"""Unit tests for Full-Lifecycle Engineering Governance (Spec, Technical Critique, Acceptance Gate)."""

from __future__ import annotations

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from codeleash.config import RootGuard, ServerConfig
from codeleash.jobs import JobManager
from codeleash.quality_gate import QualityGateStore, compute_workspace_fingerprint
from codeleash.registry import Registry, ToolContext
from codeleash.runner import CommandRunner
from codeleash.services import ServiceManager
from codeleash.tools import register_all_tools


def _init_repo(repo_dir: Path) -> None:
    subprocess.run(["git", "init", "-b", "main"], cwd=repo_dir, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "test@codeleash.dev"], cwd=repo_dir, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "CodeLeash Test"], cwd=repo_dir, check=True, capture_output=True)
    (repo_dir / "main.py").write_text("def run():\n    return 1\n", encoding="utf-8")
    subprocess.run(["git", "add", "main.py"], cwd=repo_dir, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=repo_dir, check=True, capture_output=True)


class TestFullLifecycleGovernance(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="codeleash_lc_gov_")
        self.root = Path(self._tmp.name).resolve()
        self.state_dir = self.root / "state"
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.repo = self.root / "repo"
        self.repo.mkdir(parents=True, exist_ok=True)
        _init_repo(self.repo)

        self.cfg = ServerConfig(
            allowed_roots=[str(self.root)],
            audit_log_path=self.state_dir / "audit.jsonl",
        )
        self.guard = RootGuard(self.cfg)
        self.runner = CommandRunner(self.cfg, allow_agent_delegate=False)
        self.services = ServiceManager(self.cfg)
        self.jobs = JobManager(self.cfg, allow_agent_delegate=False)
        self.registry = Registry()
        register_all_tools(self.registry)

    def tearDown(self) -> None:
        self.services.stop_all()
        self.jobs.cancel_all()
        self.runner.cancel_all()
        self._tmp.cleanup()

    def _call(self, name: str, args: dict) -> dict:
        tool = self.registry.get_tool(name)
        self.assertIsNotNone(tool, f"Tool {name} not registered")
        ctx = ToolContext(
            config=self.cfg,
            guard=self.guard,
            runner=self.runner,
            services=self.services,
            jobs=self.jobs,
            meta={},
        )
        return tool.handler(args, ctx)

    def _stamp_fresh_quality_gate(self) -> None:
        fp = compute_workspace_fingerprint(str(self.repo), self.runner)["fingerprint"]
        qg = QualityGateStore(state_dir=self.state_dir)
        qg.record(project_dir=str(self.repo), kind="compliance", fingerprint=fp, passed=True, detail="0 errors")
        qg.record(project_dir=str(self.repo), kind="verify", fingerprint=fp, passed=True, detail="all green")

    def test_full_lifecycle_gates_fail_closed_and_pass_end_to_end(self) -> None:
        cid = "conv_full_lc_1"
        wf = self._call(
            "workflow_start",
            {
                "project_dir": str(self.repo),
                "goal": "Ship full-lifecycle feature",
                "template": "full_lifecycle",
                "mode": "dag",
                "conversation_id": cid,
            },
        )
        self.assertTrue(wf["ok"])
        wf_id = wf["workflow"]["workflow_id"]
        self.assertTrue(wf["workflow"]["next_action"]["ask_user"])
        self.assertEqual(wf["workflow"]["next_action"]["action"], "request_approval")
        self.assertTrue(wf["workflow"]["requires_user_decision"])

        # 1. Attempting to close requirements_spec before spec_approved must be blocked by Stop-Gate
        blocked_spec = self._call("workflow_advance", {"workflow_id": wf_id, "step_id": "requirements_spec", "outcome": "done"})
        self.assertFalse(blocked_spec["ok"])
        self.assertTrue(blocked_spec["stop_gate_blocked"])
        self.assertIn("spec_approved", blocked_spec["missing_checks"])

        # Cannot approve spec with empty acceptance_criteria
        no_ac = self._call(
            "spec_upsert",
            {"project_dir": str(self.repo), "conversation_id": cid, "problem_statement": "Need feature", "status": "approved"},
        )
        self.assertFalse(no_ac["ok"])
        self.assertTrue(no_ac["blocked"])

        # Approve spec with 2 required ACs
        spec_ok = self._call(
            "spec_upsert",
            {
                "project_dir": str(self.repo),
                "conversation_id": cid,
                "problem_statement": "Add resilient caching",
                "goals": ["Cut latency 50%"],
                "non_goals": ["Distributed Redis cluster"],
                "acceptance_criteria": [
                    {"id": "AC-1", "title": "Cache hit returns <5ms", "verification": "unit_test"},
                    {"id": "AC-2", "title": "TTL expires cleanly", "verification": "unit_test"},
                ],
                "status": "approved",
                "approved_by": "tech-lead",
            },
        )
        self.assertTrue(spec_ok["ok"])
        self.assertTrue(spec_ok["lifecycle"]["spec_approved"])
        self.assertEqual(spec_ok["lifecycle"]["phase"], "critique")

        # Now requirements_spec + technical_plan advance cleanly
        self.assertTrue(self._call("workflow_advance", {"workflow_id": wf_id, "step_id": "requirements_spec", "outcome": "done"})["ok"])
        self.assertTrue(self._call("workflow_advance", {"workflow_id": wf_id, "step_id": "technical_plan", "outcome": "done"})["ok"])

        # 2. Technical Critique blocks approval when an open blocker exists
        crit_blocked = self._call(
            "critique_record",
            {
                "project_dir": str(self.repo),
                "conversation_id": cid,
                "summary": "Review concurrency",
                "findings": [
                    {
                        "id": "CR-1",
                        "category": "concurrency",
                        "severity": "blocker",
                        "description": "Unsynchronized dict mutation",
                        "status": "open",
                    }
                ],
                "decision": "approved",
            },
        )
        self.assertFalse(crit_blocked["ok"])
        self.assertTrue(crit_blocked["blocked"])

        # Resolve blocker -> approve critique
        crit_ok = self._call(
            "critique_record",
            {
                "project_dir": str(self.repo),
                "conversation_id": cid,
                "summary": "Review concurrency",
                "findings": [
                    {
                        "id": "CR-1",
                        "category": "concurrency",
                        "severity": "blocker",
                        "description": "Unsynchronized dict mutation",
                        "mitigation": "Guarded with threading.RLock",
                        "status": "resolved",
                    }
                ],
                "decision": "approved",
            },
        )
        self.assertTrue(crit_ok["ok"])
        self.assertTrue(crit_ok["lifecycle"]["critique_passed"])
        self.assertEqual(crit_ok["lifecycle"]["phase"], "delivery")

        self.assertTrue(self._call("workflow_advance", {"workflow_id": wf_id, "step_id": "technical_critique", "outcome": "done"})["ok"])
        self.assertTrue(self._call("workflow_advance", {"workflow_id": wf_id, "step_id": "implement", "outcome": "done"})["ok"])

        # 3. Acceptance Gate blocks when ACs unverified & Quality Gate missing
        acc_blocked = self._call("acceptance_verify", {"project_dir": str(self.repo), "conversation_id": cid})
        self.assertFalse(acc_blocked["ok"])
        self.assertTrue(acc_blocked["blocked"])
        self.assertEqual(len(acc_blocked["missing_criteria"]), 2)
        self.assertIn("compliance_verified", acc_blocked["quality_gate_missing"])

        # Stamp Quality Gate and advance verify_tests + compliance_audit
        self._stamp_fresh_quality_gate()
        self.assertTrue(self._call("workflow_advance", {"workflow_id": wf_id, "step_id": "verify_tests", "outcome": "done"})["ok"])
        self.assertTrue(self._call("workflow_advance", {"workflow_id": wf_id, "step_id": "compliance_audit", "outcome": "done"})["ok"])

        # Verify all ACs with evidence -> Acceptance Gate passes
        acc_ok = self._call(
            "acceptance_verify",
            {
                "project_dir": str(self.repo),
                "conversation_id": cid,
                "criteria_updates": [
                    {"id": "AC-1", "status": "verified", "evidence": "test_cache_hit_latency passed"},
                    {"id": "AC-2", "status": "verified", "evidence": "test_cache_ttl_expiry passed"},
                ],
                "summary": "All criteria verified",
                "signed_off_by": "qa-lead",
            },
        )
        self.assertTrue(acc_ok["ok"])
        self.assertTrue(acc_ok["lifecycle"]["acceptance_passed"])
        self.assertEqual(acc_ok["lifecycle"]["phase"], "accepted")

        # Final workflow step closes cleanly
        done_wf = self._call("workflow_advance", {"workflow_id": wf_id, "step_id": "acceptance_signoff", "outcome": "done"})
        self.assertTrue(done_wf["ok"])
        self.assertEqual(done_wf["workflow"]["status"], "completed")

        # conversation_get surfaces full lifecycle state
        conv = self._call("conversation_get", {"conversation_id": cid})
        self.assertTrue(conv["ok"])
        self.assertEqual(conv["lifecycle"]["phase"], "accepted")
        self.assertEqual(conv["lifecycle"]["ac_verified"], 2)
        self.assertEqual(conv["lifecycle"]["ac_total"], 2)

    def test_lifecycle_tools_auto_create_and_reuse_session_conversation_when_id_omitted(self) -> None:
        # Calling spec_upsert without conversation_id on a fresh repo should auto-create a canonical conversation
        spec_res = self._call(
            "spec_upsert",
            {
                "project_dir": str(self.repo),
                "problem_statement": "Harden disconnect diagnostics",
                "acceptance_criteria": [
                    {"id": "AC-1", "title": "No ValueError on omitted conversation_id", "verification": "unit_test"},
                ],
                "status": "approved",
                "approved_by": "owner",
            },
        )
        self.assertTrue(spec_res["ok"])
        self.assertTrue(spec_res.get("auto_created_conversation"))
        cid = spec_res.get("conversation_id")
        self.assertTrue(cid)

        # Calling critique_record without conversation_id should reuse the same session conversation
        crit_res = self._call(
            "critique_record",
            {
                "project_dir": str(self.repo),
                "summary": "Concurrency review",
                "decision": "approved",
            },
        )
        self.assertTrue(crit_res["ok"])
        self.assertFalse(crit_res.get("auto_created_conversation", False))

        # Calling acceptance_verify without conversation_id should resolve cleanly (blocked on unverified AC, not ValueError)
        acc_res = self._call("acceptance_verify", {"project_dir": str(self.repo)})
        self.assertFalse(acc_res["ok"])
        self.assertTrue(acc_res.get("blocked"))
        self.assertEqual(len(acc_res.get("missing_criteria") or []), 1)

    def test_plan_validate_requests_approval_on_high_risk_technical_changes(self) -> None:
        # Routine single-file edit should stay autonomous (ask_user=False)
        routine = self._call(
            "plan_validate",
            {
                "project_dir": str(self.repo),
                "tasks": [{"id": "t1", "title": "Tweak helper", "target_files": ["main.py"]}],
            },
        )
        self.assertTrue(routine["ok"])
        self.assertFalse(routine["requires_user_decision"])
        self.assertEqual(routine["approval_triggers"], [])
        self.assertFalse(routine["next_action"]["ask_user"])

        # Schema migration + dependency change should force ask_user=True & requires_user_decision=True
        risky = self._call(
            "plan_validate",
            {
                "project_dir": str(self.repo),
                "tasks": [
                    {
                        "id": "t1",
                        "title": "Add DB migration and dependency",
                        "target_files": ["migrations/001_init.sql", "pyproject.toml"],
                    }
                ],
            },
        )
        self.assertTrue(risky["ok"])
        self.assertTrue(risky["requires_user_decision"])
        kinds = {t["kind"] for t in risky["approval_triggers"]}
        self.assertIn("schema_or_migration", kinds)
        self.assertIn("dependency_change", kinds)
        self.assertTrue(risky["next_action"]["ask_user"])
        self.assertEqual(risky["next_action"]["action"], "request_approval")

        # High blast radius (>= 6 target files) should also require approval
        wide = self._call(
            "plan_validate",
            {
                "project_dir": str(self.repo),
                "tasks": [
                    {
                        "id": "t1",
                        "title": "Refactor across 6 files",
                        "target_files": [f"src/mod_{i}.py" for i in range(6)],
                    }
                ],
            },
        )
        self.assertTrue(wide["ok"])
        self.assertTrue(wide["requires_user_decision"])
        self.assertIn("high_blast_radius", {t["kind"] for t in wide["approval_triggers"]})
        self.assertTrue(wide["approval_triggers"][0]["files"])
        self.assertTrue(wide["next_action"]["ask_user"])

        # Auth/security/deploy filename matches should trigger auth_security_or_deploy
        sec = self._call(
            "plan_validate",
            {
                "project_dir": str(self.repo),
                "tasks": [
                    {
                        "id": "t1",
                        "title": "Update auth middleware and prod Dockerfile",
                        "target_files": ["src/auth_middleware.ts", "Dockerfile.prod"],
                    }
                ],
            },
        )
        self.assertTrue(sec["ok"])
        self.assertTrue(sec["requires_user_decision"])
        self.assertIn("auth_security_or_deploy", {t["kind"] for t in sec["approval_triggers"]})

        # Explicit require_user_approval=True forces request_approval even for routine 1-file edit
        explicit = self._call(
            "plan_validate",
            {
                "project_dir": str(self.repo),
                "require_user_approval": True,
                "tasks": [{"id": "t1", "title": "Need signoff", "target_files": ["main.py"]}],
            },
        )
        self.assertTrue(explicit["ok"])
        self.assertTrue(explicit["requires_user_decision"])
        self.assertTrue(explicit["next_action"]["ask_user"])
        self.assertEqual(explicit["next_action"]["action"], "request_approval")

        # Duplicate target path spellings across tasks should be deduplicated and not inflate blast radius
        dedup = self._call(
            "plan_validate",
            {
                "project_dir": str(self.repo),
                "tasks": [
                    {"id": "t1", "target_files": ["./main.py", "main.py", "./main.py"]},
                    {"id": "t2", "target_files": ["main.py", "./main.py", "main.py"]},
                ],
            },
        )
        self.assertTrue(dedup["ok"])
        self.assertFalse(dedup["requires_user_decision"])


if __name__ == "__main__":
    unittest.main()
