"""Comprehensive unit & integration tests for Per-Repo Context Engine, Scoped Rules,
On-Demand Runbooks, Durable Repo Memory, Anti-Compaction Auto-Bootstrap, and Operational Guards.
"""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from typing import Any

from codeleash.config import RootGuard, ServerConfig
from codeleash.policy import load_policy
from codeleash.quality_gate import QualityGateStore, compute_workspace_fingerprint
from codeleash.registry import Registry, ToolContext
from codeleash.repo_context import (
    RepoMemoryStore,
    compile_repo_context,
    discover_scoped_rules,
    evaluate_operational_guards,
    match_glob_pattern,
    match_scoped_rules,
    parse_frontmatter,
)
from codeleash.runner import CommandRunner
from codeleash.services import ServiceManager
from codeleash.tools import register_all_tools


def _make_ctx(root: Path, state_dir: Path, meta: dict[str, Any] | None = None) -> ToolContext:
    cfg = ServerConfig(
        allowed_roots=[str(root)],
        audit_log_path=state_dir / "audit.log",
        lifecycle_gate="off",
    )
    return ToolContext(
        config=cfg,
        guard=RootGuard(cfg),
        runner=CommandRunner(cfg),
        services=ServiceManager(cfg),
        client_name="test-client",
        meta=meta or {},
    )


class TestRepoContextAndGuards(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_path = Path(self._tmp.name).resolve()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_parse_frontmatter_and_glob_matching(self) -> None:
        raw = """---
name: deploy-rules
description: Production deploy rules
alwaysApply: false
globs:
  - deploy/**
  - wrangler.toml
required_before_tools: [git_push, docker_build]
---
# Deploy Rules
Never run wrangler r2 directly.
"""
        meta, body = parse_frontmatter(raw)
        self.assertEqual(meta["name"], "deploy-rules")
        self.assertIs(meta["alwaysApply"], False)
        self.assertEqual(meta["globs"], ["deploy/**", "wrangler.toml"])
        self.assertEqual(meta["required_before_tools"], ["git_push", "docker_build"])
        self.assertIn("Never run wrangler r2 directly.", body)

        self.assertTrue(match_glob_pattern("deploy/prod/config.yml", "deploy/**"))
        self.assertTrue(match_glob_pattern("wrangler.toml", "wrangler.toml"))
        self.assertTrue(match_glob_pattern("services/api/Dockerfile", "**/Dockerfile"))
        self.assertFalse(match_glob_pattern("src/main.py", "deploy/**"))

    def test_hierarchical_context_compiler_and_secret_redaction(self) -> None:
        repo = self.tmp_path / "repo"
        (repo / "services" / "api").mkdir(parents=True)
        (repo / ".codeleash").mkdir(parents=True)
        (repo / ".codeleash" / "context.md").write_text(
            "Always run `npm run deploy:prod` via Wrangler. API_KEY=sk-1234567890abcdefghijklmnop",
            encoding="utf-8",
        )
        (repo / "AGENTS.md").write_text("Root rule: never push directly to main.", encoding="utf-8")
        (repo / "services" / "api" / "AGENTS.md").write_text(
            "API service rule: run pytest services/api before deploy.",
            encoding="utf-8",
        )

        store = RepoMemoryStore(self.tmp_path / "state" / "repo_memory")
        compiled = compile_repo_context(
            str(repo),
            rel_path="services/api/app.py",
            store=store,
            session_key="conv:test-1",
        )
        self.assertTrue(compiled["has_context"])
        self.assertIn("[REDACTED]", compiled["digest"])
        self.assertNotIn("sk-1234567890", compiled["digest"])
        self.assertIn("Root rule: never push directly to main.", compiled["digest"])
        self.assertIn("API service rule: run pytest services/api before deploy.", compiled["digest"])
        paths = [s["path"] for s in compiled["guardrail_sources"]]
        self.assertIn(".codeleash/context.md", paths)
        self.assertIn("AGENTS.md", paths)
        self.assertIn("services/api/AGENTS.md", paths)

    def test_scoped_rules_across_codeleash_claude_and_cursor_formats(self) -> None:
        repo = self.tmp_path / "repo"
        (repo / ".codeleash" / "rules").mkdir(parents=True)
        (repo / ".claude" / "rules").mkdir(parents=True)
        (repo / ".cursor" / "rules").mkdir(parents=True)

        (repo / ".codeleash" / "rules" / "deploy.md").write_text(
            "---\nglobs: [deploy/**, Dockerfile]\n---\nUse multi-stage Docker builds.",
            encoding="utf-8",
        )
        (repo / ".claude" / "rules" / "migrations.md").write_text(
            "---\npaths: migrations/**\n---\nNever edit applied migrations.",
            encoding="utf-8",
        )
        (repo / ".cursor" / "rules" / "python.mdc").write_text(
            "---\ndescription: Python typing\nglobs: **/*.py\nalwaysApply: false\n---\nUse from __future__ import annotations.",
            encoding="utf-8",
        )

        all_rules = discover_scoped_rules(str(repo))
        self.assertEqual(len(all_rules), 3)

        py_matches = match_scoped_rules(str(repo), rel_paths=["src/app.py"])
        self.assertEqual(len(py_matches), 1)
        self.assertEqual(py_matches[0]["source"], ".cursor/rules/python.mdc")

        deploy_matches = match_scoped_rules(str(repo), rel_paths=["deploy/prod.yaml"])
        self.assertEqual(len(deploy_matches), 1)
        self.assertEqual(deploy_matches[0]["source"], ".codeleash/rules/deploy.md")

        mig_matches = match_scoped_rules(str(repo), rel_paths=["migrations/001_init.sql"])
        self.assertEqual(len(mig_matches), 1)
        self.assertEqual(mig_matches[0]["source"], ".claude/rules/migrations.md")

    def test_runbook_required_before_tools_and_hash_invalidation(self) -> None:
        repo = self.tmp_path / "repo"
        rb_dir = repo / ".codeleash" / "runbooks"
        rb_dir.mkdir(parents=True)
        rb_path = rb_dir / "deploy.md"
        rb_path.write_text(
            "---\nname: deploy\ndescription: Production deploy steps\nrequired_before_tools: [git_push, docker_build]\n---\n1. Run tests\n2. Run npm run deploy:prod\n",
            encoding="utf-8",
        )

        state_dir = self.tmp_path / "state"
        ctx = _make_ctx(repo, state_dir, meta={"conversationId": "conv-A"})
        reg = Registry()
        register_all_tools(reg)

        store = RepoMemoryStore(state_dir / "repo_memory")
        blocked = evaluate_operational_guards(
            tool_name="docker_build",
            args={"project_dir": str(repo), "tag": "app:latest"},
            project_dir=str(repo),
            ctx=ctx,
            store=store,
            session_key="meta:conv-A",
        )
        self.assertIsNotNone(blocked)
        assert blocked is not None
        self.assertFalse(blocked["ok"])
        self.assertEqual(blocked["error_code"], "OPERATIONAL_GUARD_BLOCKED")
        self.assertEqual(blocked["required_runbook"], "deploy")

        get_rb = reg.get_tool("repo_runbook_get")
        assert get_rb is not None
        rb_res = get_rb.handler({"project_dir": str(repo), "name": "deploy"}, ctx)
        self.assertTrue(rb_res["ok"])
        self.assertTrue(rb_res["acknowledged_in_session"])

        allowed = evaluate_operational_guards(
            tool_name="docker_build",
            args={"project_dir": str(repo), "tag": "app:latest"},
            project_dir=str(repo),
            ctx=ctx,
            store=store,
            session_key="meta:conv-A",
        )
        self.assertIsNone(allowed)

        # New session (compaction or new chat) -> blocked again until re-read
        blocked_new_sess = evaluate_operational_guards(
            tool_name="docker_build",
            args={"project_dir": str(repo), "tag": "app:latest"},
            project_dir=str(repo),
            ctx=ctx,
            store=store,
            session_key="meta:conv-B",
        )
        self.assertIsNotNone(blocked_new_sess)
        assert blocked_new_sess is not None
        self.assertEqual(blocked_new_sess["error_code"], "OPERATIONAL_GUARD_BLOCKED")

        # Updating runbook content invalidates old hash even in conv-A
        rb_path.write_text(
            "---\nname: deploy\ndescription: Updated deploy steps\nrequired_before_tools: [git_push, docker_build]\n---\n1. Run smoke test\n2. Deploy\n",
            encoding="utf-8",
        )
        blocked_changed = evaluate_operational_guards(
            tool_name="docker_build",
            args={"project_dir": str(repo), "tag": "app:latest"},
            project_dir=str(repo),
            ctx=ctx,
            store=store,
            session_key="meta:conv-A",
        )
        self.assertIsNotNone(blocked_changed)
        assert blocked_changed is not None
        self.assertEqual(blocked_changed["error_code"], "OPERATIONAL_GUARD_BLOCKED")

    def test_operational_guards_blocked_commands_protected_paths_and_preconditions(self) -> None:
        repo = self.tmp_path / "repo"
        (repo / "deploy").mkdir(parents=True)
        (repo / "deploy" / "prod.yaml").write_text("replicas: 2\n", encoding="utf-8")
        (repo / ".codeleash" / "runbooks").mkdir(parents=True)
        (repo / ".codeleash" / "runbooks" / "deploy.md").write_text(
            "---\nname: deploy\n---\nDeploy checklist.\n", encoding="utf-8"
        )
        policy_data = {
            "version": "1.0",
            "operational_guards": {
                "blocked_commands": [
                    {
                        "id": "no-wrangler-r2",
                        "pattern": r"wrangler\s+r2",
                        "is_regex": True,
                        "tools": ["run_verify", "job_start"],
                        "message": "Do not use wrangler r2 in this repo.",
                        "instead_do": "Use `cf r2 objects put` instead.",
                    }
                ],
                "protected_paths": [
                    {
                        "id": "protect-deploy-dir",
                        "globs": ["deploy/**"],
                        "require_runbook": "deploy",
                        "block_direct_edit": False,
                        "message": "Read deploy runbook before editing deploy configs.",
                    }
                ],
                "required_preconditions": [
                    {
                        "id": "push-needs-quality-gate",
                        "tools": ["git_push"],
                        "require_quality_gate": True,
                        "message": "Pass quality gate before pushing.",
                    }
                ],
            },
        }
        (repo / ".mcp-policy.json").write_text(json.dumps(policy_data, indent=2), encoding="utf-8")

        state_dir = self.tmp_path / "state"
        ctx = _make_ctx(repo, state_dir, meta={"conversationId": "conv-guard"})
        reg = Registry()
        register_all_tools(reg)

        run_verify_tool = reg.get_tool("run_verify")
        assert run_verify_tool is not None
        res_cmd = run_verify_tool.handler(
            {"project_dir": str(repo), "binary": "npx", "args": ["wrangler", "r2", "object", "put"]},
            ctx,
        )
        self.assertFalse(res_cmd["ok"])
        self.assertEqual(res_cmd["error_code"], "OPERATIONAL_GUARD_BLOCKED")
        self.assertEqual(res_cmd["guard_id"], "no-wrangler-r2")
        self.assertIn("cf r2", res_cmd["instead_do"])

        patch_tool = reg.get_tool("apply_patch")
        assert patch_tool is not None
        res_patch_blocked = patch_tool.handler(
            {
                "project_dir": str(repo),
                "file_path": "deploy/prod.yaml",
                "edits": [{"old_text": "replicas: 2", "new_text": "replicas: 3"}],
            },
            ctx,
        )
        self.assertFalse(res_patch_blocked["ok"])
        self.assertEqual(res_patch_blocked["error_code"], "OPERATIONAL_GUARD_BLOCKED")
        self.assertEqual(res_patch_blocked["required_runbook"], "deploy")

        rb_tool = reg.get_tool("repo_runbook_get")
        assert rb_tool is not None
        rb_tool.handler({"project_dir": str(repo), "name": "deploy"}, ctx)
        res_patch_ok = patch_tool.handler(
            {
                "project_dir": str(repo),
                "file_path": "deploy/prod.yaml",
                "edits": [{"old_text": "replicas: 2", "new_text": "replicas: 3"}],
            },
            ctx,
        )
        self.assertTrue(res_patch_ok["ok"])

        store = RepoMemoryStore(state_dir / "repo_memory")
        res_push_blocked = evaluate_operational_guards(
            tool_name="git_push",
            args={"project_dir": str(repo), "branch": "feat/test"},
            project_dir=str(repo),
            ctx=ctx,
            store=store,
            session_key="meta:conv-guard",
        )
        self.assertIsNotNone(res_push_blocked)
        assert res_push_blocked is not None
        self.assertEqual(res_push_blocked["guard_id"], "push-needs-quality-gate")

        fp = compute_workspace_fingerprint(str(repo), ctx.runner)
        qstore = QualityGateStore(state_dir=state_dir)
        qstore.record(project_dir=str(repo), kind="compliance", fingerprint=fp["fingerprint"], passed=True, detail="ok")
        qstore.record(project_dir=str(repo), kind="verify", fingerprint=fp["fingerprint"], passed=True, detail="ok")
        res_push_ok = evaluate_operational_guards(
            tool_name="git_push",
            args={"project_dir": str(repo), "branch": "feat/test"},
            project_dir=str(repo),
            ctx=ctx,
            store=store,
            session_key="meta:conv-guard",
        )
        self.assertIsNone(res_push_ok)

    def test_anti_compaction_auto_bootstrap_and_repo_memory_promotion(self) -> None:
        repo = self.tmp_path / "repo"
        (repo / "src").mkdir(parents=True)
        (repo / "src" / "main.py").write_text("x = 1\n", encoding="utf-8")
        (repo / "AGENTS.md").write_text("Deploy rule: always tag release before deploy.", encoding="utf-8")
        (repo / ".codeleash" / "rules").mkdir(parents=True)
        (repo / ".codeleash" / "rules" / "py.md").write_text(
            "---\nglobs: [src/**/*.py]\n---\nAll Python files must remain zero-dependency.",
            encoding="utf-8",
        )

        state_dir = self.tmp_path / "state"
        ctx_a = _make_ctx(repo, state_dir, meta={"conversationId": "conv-1"})
        reg = Registry()
        register_all_tools(reg)

        upsert_tool = reg.get_tool("repo_memory_upsert")
        assert upsert_tool is not None
        up_res = upsert_tool.handler(
            {
                "project_dir": str(repo),
                "title": "Staging deploy script",
                "content": "Always run ./scripts/deploy_staging.sh instead of docker push.",
                "category": "deploy",
                "priority": "critical",
                "sync_to_repo_file": True,
            },
            ctx_a,
        )
        self.assertTrue(up_res["ok"])
        mem_id = up_res["memory"]["memory_id"]
        self.assertTrue((repo / ".codeleash" / "repo-memory.json").is_file())

        read_tool = reg.get_tool("read_file")
        assert read_tool is not None
        r1 = read_tool.handler({"project_dir": str(repo), "file_path": "src/main.py"}, ctx_a)
        self.assertTrue(r1["ok"])
        self.assertIn("_repo_context", r1)
        self.assertTrue(r1["_repo_context"]["auto_injected"])
        self.assertIn("Staging deploy script", r1["_repo_context"]["digest"])
        self.assertIn("_scoped_rules", r1)
        self.assertTrue(any("zero-dependency" in sr["content"] for sr in r1["_scoped_rules"]))

        # Second read in same session skips duplicate _repo_context but keeps _scoped_rules
        r2 = read_tool.handler({"project_dir": str(repo), "file_path": "src/main.py"}, ctx_a)
        self.assertNotIn("_repo_context", r2)
        self.assertIn("_scoped_rules", r2)

        # Compaction / new conversation -> auto-re-injects _repo_context
        ctx_b = _make_ctx(repo, state_dir, meta={"conversationId": "conv-2"})
        r3 = read_tool.handler({"project_dir": str(repo), "file_path": "src/main.py"}, ctx_b)
        self.assertIn("_repo_context", r3)
        self.assertIn("Deploy rule: always tag release before deploy.", r3["_repo_context"]["digest"])

        promote_tool = reg.get_tool("promote_memory_to_guard")
        assert promote_tool is not None
        prom = promote_tool.handler(
            {
                "project_dir": str(repo),
                "memory_id": mem_id,
                "guard_type": "blocked_commands",
                "pattern": r"docker\s+push",
                "instead_do": "Run ./scripts/deploy_staging.sh instead.",
            },
            ctx_b,
        )
        self.assertTrue(prom["ok"])
        pol = load_policy(str(repo))
        self.assertTrue(
            any(g["id"] == f"guard-{mem_id}" for g in pol["operational_guards"]["blocked_commands"])
        )

    def test_nested_monorepo_operational_guards_scoping(self) -> None:
        repo = self.tmp_path / "mono"
        svc = repo / "services" / "billing"
        svc.mkdir(parents=True)
        (repo / ".mcp-policy.json").write_text(
            json.dumps({
                "version": "1.0",
                "operational_guards": {
                    "blocked_commands": [{"id": "root-cmd", "pattern": "rm -rf /", "message": "No"}]
                },
            }),
            encoding="utf-8",
        )
        (svc / ".mcp-policy.json").write_text(
            json.dumps({
                "version": "1.0",
                "operational_guards": {
                    "protected_paths": [
                        {"id": "billing-migrations", "globs": ["migrations/**"], "block_direct_edit": True}
                    ]
                },
            }),
            encoding="utf-8",
        )
        pol = load_policy(str(repo), "services/billing/migrations/001.sql")
        pp = pol["operational_guards"]["protected_paths"]
        self.assertEqual(len(pp), 1)
        self.assertEqual(pp[0]["globs"], ["services/billing/migrations/**"])
        self.assertEqual(len(pol["operational_guards"]["blocked_commands"]), 1)

    def test_auto_progress_workflow_dag_and_lifecycle_phases(self) -> None:
        from codeleash.workflow import WorkflowStore

        repo = self.tmp_path / "repo"
        repo.mkdir()
        (repo / "app.py").write_text("x = 1\n", encoding="utf-8")

        state_dir = self.tmp_path / "state"
        ctx = _make_ctx(repo, state_dir, meta={"conversationId": "conv-auto"})
        reg = Registry()
        register_all_tools(reg)

        conv_tool = reg.get_tool("conversation_upsert")
        wf_tool = reg.get_tool("workflow_start")
        read_tool = reg.get_tool("read_file")
        patch_tool = reg.get_tool("apply_patch")
        comp_tool = reg.get_tool("check_compliance")
        rev_tool = reg.get_tool("subagent_review_record")
        assert all([conv_tool, wf_tool, read_tool, patch_tool, comp_tool, rev_tool])

        conv_tool.handler({"project_dir": str(repo), "conversation_id": "conv-auto", "title": "Fix bug"}, ctx)
        wf_res = wf_tool.handler(
            {"project_dir": str(repo), "conversation_id": "conv-auto", "goal": "Fix app", "template": "bugfix"},
            ctx,
        )
        wf_id = wf_res["workflow"]["workflow_id"]

        read_tool.handler({"project_dir": str(repo), "file_path": "app.py"}, ctx)
        patch_tool.handler(
            {
                "project_dir": str(repo),
                "file_path": "app.py",
                "edits": [{"old_text": "x = 1", "new_text": "x = 2"}],
            },
            ctx,
        )
        comp_tool.handler({"project_dir": str(repo), "files": ["app.py"]}, ctx)
        rev_res = rev_tool.handler(
            {
                "project_dir": str(repo),
                "reviewer_type": "subagent",
                "verdict": "approved",
                "summary": "Clean minimal fix verified.",
                "reviewed_files": ["app.py"],
            },
            ctx,
        )
        self.assertTrue(rev_res["ok"])
        self.assertTrue(rev_res["review_passed"])

        wf_store = WorkflowStore(state_dir=state_dir)
        status = wf_store.status(workflow_id=wf_id)["workflow"]
        step_map = {s["id"]: s["status"] for s in status["steps"]}
        self.assertEqual(step_map["reproduce"], "done")
        self.assertEqual(step_map["localize"], "done")
        self.assertEqual(step_map["patch"], "done")
        self.assertEqual(step_map["verify_fix"], "done")
        self.assertEqual(step_map["subagent_review"], "done")

        lc = wf_store.get_lifecycle(conversation_id="conv-auto")["lifecycle"]
        self.assertTrue(lc["requirements_ok"])
        self.assertTrue(lc["critique_or_review_ok"])
        self.assertTrue(lc["code_verify_passed"])
        self.assertTrue(lc["subagent_review_passed"])

    def test_subagent_review_gate_rejects_self_review_and_invalidates_on_edit(self) -> None:
        repo = self.tmp_path / "repo"
        repo.mkdir()
        (repo / "main.py").write_text("val = 1\n", encoding="utf-8")
        (repo / ".mcp-policy.json").write_text(
            json.dumps({
                "version": "1.0",
                "operational_guards": {
                    "required_preconditions": [
                        {
                            "id": "push-needs-subagent-review",
                            "tools": ["git_push"],
                            "require_subagent_review": True,
                        }
                    ]
                },
            }),
            encoding="utf-8",
        )

        state_dir = self.tmp_path / "state"
        ctx = _make_ctx(repo, state_dir, meta={"conversationId": "conv-rev"})
        reg = Registry()
        register_all_tools(reg)

        store = RepoMemoryStore(state_dir / "repo_memory")
        blocked = evaluate_operational_guards(
            tool_name="git_push",
            args={"project_dir": str(repo), "branch": "feat/x"},
            project_dir=str(repo),
            ctx=ctx,
            store=store,
            session_key="meta:conv-rev",
        )
        self.assertIsNotNone(blocked)
        assert blocked is not None
        self.assertEqual(blocked["guard_id"], "push-needs-subagent-review")

        # Self-review must be rejected
        rev_tool = reg.get_tool("subagent_review_record")
        assert rev_tool is not None
        self_rev = rev_tool.handler(
            {
                "project_dir": str(repo),
                "reviewer_type": "self",
                "verdict": "approved",
                "summary": "Looks good to me",
            },
            ctx,
        )
        self.assertFalse(self_rev["ok"])
        self.assertEqual(self_rev["error_code"], "SUBAGENT_REVIEW_REQUIRED")

        # Independent subagent review passes -> unlocks git_push
        ok_rev = rev_tool.handler(
            {
                "project_dir": str(repo),
                "reviewer_type": "subagent",
                "verdict": "approved",
                "summary": "Audited logic and edge cases.",
                "reviewed_files": ["main.py"],
            },
            ctx,
        )
        self.assertTrue(ok_rev["ok"])
        self.assertIsNone(
            evaluate_operational_guards(
                tool_name="git_push",
                args={"project_dir": str(repo), "branch": "feat/x"},
                project_dir=str(repo),
                ctx=ctx,
                store=store,
                session_key="meta:conv-rev",
            )
        )

        # Editing file after review invalidates fingerprint -> re-blocks git_push!
        (repo / "main.py").write_text("val = 999\n", encoding="utf-8")
        reblocked = evaluate_operational_guards(
            tool_name="git_push",
            args={"project_dir": str(repo), "branch": "feat/x"},
            project_dir=str(repo),
            ctx=ctx,
            store=store,
            session_key="meta:conv-rev",
        )
        self.assertIsNotNone(reblocked)
        assert reblocked is not None
        self.assertEqual(reblocked["guard_id"], "push-needs-subagent-review")

    def test_subagent_review_gate_enabled_by_default_for_all_repos_and_overridable(self) -> None:
        from codeleash.config import load_config

        repo_a = self.tmp_path / "repo_a"
        repo_b = self.tmp_path / "repo_b"
        repo_a.mkdir()
        repo_b.mkdir()
        (repo_a / "app.py").write_text("a = 1\n", encoding="utf-8")
        (repo_b / "app.py").write_text("b = 1\n", encoding="utf-8")

        cfg_path = self.tmp_path / "config.json"
        cfg_path.write_text(
            json.dumps({
                "allowed_roots": [str(repo_a), str(repo_b)],
                "subagent_review_gate_overrides": {str(repo_b): "off"},
            }),
            encoding="utf-8",
        )
        cfg = load_config(config_path_override=str(cfg_path))
        self.assertEqual(cfg.subagent_review_gate, "on")
        self.assertEqual(cfg.subagent_review_gate_for(str(repo_a)), "on")
        self.assertEqual(cfg.subagent_review_gate_for(str(repo_b)), "off")

        state_dir = self.tmp_path / "state"
        state_dir.mkdir(parents=True, exist_ok=True)
        cfg.audit_log_path = state_dir / "audit.jsonl"
        ctx = ToolContext(
            config=cfg,
            guard=RootGuard(cfg),
            runner=CommandRunner(cfg),
            services=ServiceManager(cfg),
            client_name="test-client",
            meta={"conversationId": "conv-default-gate"},
        )
        reg = Registry()
        register_all_tools(reg)
        store = RepoMemoryStore(state_dir / "repo_memory")

        # Repo A has NO .mcp-policy.json, yet both git_push and github_pr_create are blocked by default
        for tname in ("git_push", "github_pr_create"):
            blocked = evaluate_operational_guards(
                tool_name=tname,
                args={"project_dir": str(repo_a)},
                project_dir=str(repo_a),
                ctx=ctx,
                store=store,
                session_key="meta:conv-default-gate",
            )
            self.assertIsNotNone(blocked)
            assert blocked is not None
            self.assertEqual(blocked["guard_id"], "default-subagent-review-gate")

        # Repo B explicitly opted out via override -> allowed
        self.assertIsNone(
            evaluate_operational_guards(
                tool_name="git_push",
                args={"project_dir": str(repo_b)},
                project_dir=str(repo_b),
                ctx=ctx,
                store=store,
                session_key="meta:conv-default-gate",
            )
        )

        # Recording independent subagent review unlocks Repo A for both git_push & github_pr_create
        rev_tool = reg.get_tool("subagent_review_record")
        assert rev_tool is not None
        res_rev = rev_tool.handler(
            {
                "project_dir": str(repo_a),
                "reviewer_type": "subagent",
                "verdict": "approved",
                "summary": "Independent subagent review passed.",
                "reviewed_files": ["app.py"],
            },
            ctx,
        )
        self.assertTrue(res_rev["ok"])
        for tname in ("git_push", "github_pr_create"):
            self.assertIsNone(
                evaluate_operational_guards(
                    tool_name=tname,
                    args={"project_dir": str(repo_a)},
                    project_dir=str(repo_a),
                    ctx=ctx,
                    store=store,
                    session_key="meta:conv-default-gate",
                )
            )

    def test_blocked_commands_enforced_on_job_start_and_verify_pipeline(self) -> None:
        repo = self.tmp_path / "repo_blocked_cmds"
        repo.mkdir()
        (repo / ".mcp-policy.json").write_text(
            json.dumps({
                "operational_guards": {
                    "blocked_commands": [
                        {
                            "id": "no-pytest-durations",
                            "pattern": r"pytest\s+--durations",
                            "message": "pytest --durations is blocked in this repo.",
                            "instead_do": "Run pytest -q instead.",
                        },
                        {
                            "id": "no-force-push",
                            "pattern": r"git\s+push\s+--force",
                            "message": "Force push is forbidden.",
                        },
                    ]
                },
                "pipelines": {
                    "bad_policy_pipe": {
                        "stages": [
                            {"name": "unit", "binary": "pytest", "args": ["--durations=0"]},
                        ],
                    },
                    "bad_finally_pipe": {
                        "stages": [
                            {"name": "ok", "binary": "python3", "args": ["-V"]},
                        ],
                        "finally": [
                            {"name": "cleanup", "binary": "pytest", "args": ["--durations=5"]},
                        ],
                    },
                },
            }),
            encoding="utf-8",
        )
        state_dir = self.tmp_path / "state_blocked_cmds"
        ctx = _make_ctx(repo, state_dir, meta={"conversationId": "conv-blocked"})
        store = RepoMemoryStore(state_dir / "repo_memory")

        # 1. job_start with binary + args must be blocked
        job_blocked = evaluate_operational_guards(
            tool_name="job_start",
            args={"project_dir": str(repo), "binary": "pytest", "args": ["--durations=0"]},
            project_dir=str(repo),
            ctx=ctx,
            store=store,
            session_key="meta:conv-blocked",
        )
        self.assertIsNotNone(job_blocked)
        assert job_blocked is not None
        self.assertFalse(job_blocked["ok"])
        self.assertEqual(job_blocked["error_code"], "OPERATIONAL_GUARD_BLOCKED")
        self.assertEqual(job_blocked["guard_id"], "no-pytest-durations")

        # 2. verify_pipeline with ad-hoc stages must be blocked
        pipe_adhoc_blocked = evaluate_operational_guards(
            tool_name="verify_pipeline",
            args={
                "project_dir": str(repo),
                "stages": [{"binary": "pytest", "args": ["--durations=0"]}],
            },
            project_dir=str(repo),
            ctx=ctx,
            store=store,
            session_key="meta:conv-blocked",
        )
        self.assertIsNotNone(pipe_adhoc_blocked)
        assert pipe_adhoc_blocked is not None
        self.assertFalse(pipe_adhoc_blocked["ok"])
        self.assertEqual(pipe_adhoc_blocked["error_code"], "OPERATIONAL_GUARD_BLOCKED")
        self.assertEqual(pipe_adhoc_blocked["guard_id"], "no-pytest-durations")

        # 3. verify_pipeline referencing a policy-defined pipeline (stages or finally) must be blocked
        for pipe_name in ("bad_policy_pipe", "bad_finally_pipe"):
            pipe_named_blocked = evaluate_operational_guards(
                tool_name="verify_pipeline",
                args={"project_dir": str(repo), "pipeline": pipe_name},
                project_dir=str(repo),
                ctx=ctx,
                store=store,
                session_key="meta:conv-blocked",
            )
            self.assertIsNotNone(pipe_named_blocked, f"Expected pipeline '{pipe_name}' to be blocked")
            assert pipe_named_blocked is not None
            self.assertEqual(pipe_named_blocked["error_code"], "OPERATIONAL_GUARD_BLOCKED")

        # 4. service_start with command array must be blocked
        svc_blocked = evaluate_operational_guards(
            tool_name="service_start",
            args={"project_dir": str(repo), "command": ["git", "push", "--force"]},
            project_dir=str(repo),
            ctx=ctx,
            store=store,
            session_key="meta:conv-blocked",
        )
        self.assertIsNotNone(svc_blocked)
        assert svc_blocked is not None
        self.assertEqual(svc_blocked["error_code"], "OPERATIONAL_GUARD_BLOCKED")
        self.assertEqual(svc_blocked["guard_id"], "no-force-push")

        # 5. Safe job_start / verify_pipeline (including list_only=True) remain allowed
        self.assertIsNone(
            evaluate_operational_guards(
                tool_name="job_start",
                args={"project_dir": str(repo), "binary": "pytest", "args": ["-q"]},
                project_dir=str(repo),
                ctx=ctx,
                store=store,
                session_key="meta:conv-blocked",
            )
        )
        self.assertIsNone(
            evaluate_operational_guards(
                tool_name="verify_pipeline",
                args={"project_dir": str(repo), "pipeline": "bad_policy_pipe", "list_only": True},
                project_dir=str(repo),
                ctx=ctx,
                store=store,
                session_key="meta:conv-blocked",
            )
        )


if __name__ == "__main__":
    unittest.main()
