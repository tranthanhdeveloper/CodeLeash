"""Built-in MCP workflow prompts for compliant, token-efficient coding in ChatGPT & Claude Desktop."""

from __future__ import annotations

from typing import Any

from .registry import Registry


def _prompt_implement_with_compliance(args: dict[str, Any]) -> list[dict[str, Any]]:
    project_dir = args.get("project_dir", "<project_dir>")
    task = args.get("task", "Describe the feature or bug fix")
    text = (
        f"You are working on `{project_dir}` using CodeLeash exclusively (never fall back to sandbox/shell file tools).\n"
        f"Task: {task}\n\n"
        "Follow this autonomous, token-efficient, compliance-first DAG workflow strictly:\n"
        "0. Call `project_overview`, `list_policies`, and `plan_validate` to verify target files, dependencies, scoped rules, "
        "active bug lessons, and blast radius before editing. Then start `workflow_start(project_dir, goal, template='implement', mode='dag')` "
        "and follow each returned `next_action`. Whenever `ask_user: false`, continue automatically WITHOUT pausing; "
        "ALWAYS pause and ask the user to approve the technical solution before editing whenever "
        "`plan_validate` or workflow returns `requires_user_decision: true` / `ask_user: true` "
        "(e.g., DB schema/migrations, new dependencies, auth/security/deploy config, high blast radius), "
        "or on external actions like `git_push`.\n"
        "1. Before writing any helper or utility, call `find_reusable` with relevant keywords to reuse existing code.\n"
        "2. Use `get_file_outline` before `read_file` so you only read the exact line ranges needed.\n"
        "3. Before editing shared symbols, call `get_symbol_impact` to check blast radius.\n"
        "4. Apply changes with `apply_patch` or `apply_batch_patch` (keep `verify_compliance: true`). Fix every reported compliance error automatically.\n"
        "5. Run relevant tests/lint (`run_verify`, `node_test`, `node_lint_typecheck`, or `xcode_test`) and finish with `check_compliance` "
        "to satisfy deterministic `done_when` Stop-Gates. For long commands (>20s), use `job_start(initial_wait_sec=10)` + `job_status(wait_sec=12)`.\n"
        "6. Advance steps with `workflow_advance` (soft steps may be reordered or skipped with `skip_reason`; `hard_gate` steps cannot be skipped without `user_override=true`). "
        "If any MCP tool caused friction, call `submit_tool_feedback` briefly at the end."
    )
    return [{"role": "user", "content": {"type": "text", "text": text}}]


def _prompt_codeleash_workflow(args: dict[str, Any]) -> list[dict[str, Any]]:
    from .protocol import SERVER_INSTRUCTIONS

    project_dir = str(args.get("project_dir") or "").strip()
    scope = f"Target repository: `{project_dir}`\n\n" if project_dir else ""
    text = (
        f"{scope}{SERVER_INSTRUCTIONS}\n\n"
        "Quick Reference:\n"
        "- Inspect: `list_allowed_roots`, `project_overview`, `find_files`, `grep_code`, `get_file_outline`, `read_file`, `get_symbol_impact`, `git_inspect`\n"
        "- Plan & Track: `plan_validate`, `workflow_start(mode='dag')`, `workflow_advance`, `conversation_upsert`, `task_upsert`, `conversation_list`\n"
        "- Edit & Verify: `apply_patch`, `apply_batch_patch`, `check_compliance`, `run_verify`, `job_start(initial_wait_sec<=10)`, `job_status(wait_sec<=12)`\n"
        "- Git & GitHub: `git_worktree_list`, `git_worktree_create`, `git_worktree_remove`, `git_worktree_prune`, `git_commit`, `git_push`, `git_mv`, `github_pr_list`, `github_pr_create`, `github_ci_status`, `github_pr_merge`"
    )
    return [{"role": "user", "content": {"type": "text", "text": text}}]


def _prompt_review_changes(args: dict[str, Any]) -> list[dict[str, Any]]:
    project_dir = args.get("project_dir", "<project_dir>")
    text = (
        f"Review the current uncommitted changes in `{project_dir}`:\n"
        "1. Call `git_inspect` to view status and compact diff.\n"
        "2. Call `check_compliance` to detect banned calls, architecture boundary violations, syntax issues, and duplicated logic.\n"
        "3. Summarize findings concisely by severity (Blocker / Reuse Opportunity / Nit) with exact file:line references."
    )
    return [{"role": "user", "content": {"type": "text", "text": text}}]


def _prompt_fix_failing_tests(args: dict[str, Any]) -> list[dict[str, Any]]:
    project_dir = args.get("project_dir", "<project_dir>")
    text = (
        f"Diagnose and fix failing tests in `{project_dir}`:\n"
        "1. Detect stack with `detect_project` and run the appropriate test tool (`run_verify`, `node_test`, `swift_test`, or `xcode_test`).\n"
        "2. Read only the failing test and implementation line ranges with `read_file`.\n"
        "3. Patch minimally with `apply_patch` (respecting compliance rules) and re-run tests until green."
    )
    return [{"role": "user", "content": {"type": "text", "text": text}}]


def _prompt_review_mcp_feedback(args: dict[str, Any]) -> list[dict[str, Any]]:
    tool_name = str(args.get("tool_name") or "").strip()
    status = str(args.get("status") or "open").strip()
    filter_hint = f" (filter: `tool_name={tool_name}`, `status={status}`)" if tool_name else f" (filter: `status={status}`)"
    text = (
        f"Review accumulated AI feedback on CodeLeash tools and inputs{filter_hint}:\n"
        f"1. Call `review_tool_feedback` with `status={status!r}`"
        + (f" and `tool_name={tool_name!r}`" if tool_name else "")
        + " to inspect ranked hotspots and concrete sample inputs.\n"
        "2. Group recurring issues by root cause (schema clarity, error messages, token verbosity, missing parameters, or bugs) and propose concrete, minimal code changes.\n"
        "3. After applying and verifying a fix, mark the addressed items with `update_feedback_status(status='resolved', resolution_note=...)`."
    )
    return [{"role": "user", "content": {"type": "text", "text": text}}]


def _prompt_product_design_review(args: dict[str, Any]) -> list[dict[str, Any]]:
    project_dir = args.get("project_dir", "<project_dir>")
    goal = args.get("goal", "Describe the product/customer outcome you want to achieve")
    text = (
        f"You are acting as a Product-Driven, Customer-Driven, Day-2 Operations Architect for `{project_dir}`.\n"
        f"Owner Goal / Proposal: {goal}\n\n"
        "DO NOT write code yet. First complete this structured Product & Ops Design Review:\n"
        "1. Call `repo_context_get(project_dir=...)` to read the repo's Product & Operations Charter (`.codeleash/product-charter.md`) and operational memories.\n"
        "2. Challenge the proposal from 3 independent perspectives:\n"
        "   - **Product Owner & Customer UX**: What real customer pain does this solve? Is there a simpler or zero-code alternative? What happens on empty states, offline/slow networks, denied permissions, or legacy data?\n"
        "   - **Day-2 Operations & SRE Pre-Mortem**: Assume this shipped and caused a production incident 2 weeks later — list the top 3 realistic failure modes (migrations, daemon/non-TTY env, timeouts, resource leaks, quota/cost spikes, rollback).\n"
        "   - **Architecture & Blast Radius**: Inspect existing reusable helpers (`find_reusable`) and blast radius (`get_symbol_impact`).\n"
        "3. Record the structured spec via `spec_upsert(customer_value=..., owner_outcome=..., unhappy_paths=..., ops_constraints=...)` "
        "and adversarial Pre-Mortem via `critique_record(product_alignment_notes=..., ops_readiness_notes=..., simpler_alternative_considered=..., pre_mortem=..., ux_edge_cases=..., require_product_ops_rubric=True)`.\n"
        "4. Present 2-3 concrete options with user/ops trade-offs and wait for the owner's decision before editing code."
    )
    return [{"role": "user", "content": {"type": "text", "text": text}}]


def register_all_prompts(registry: Registry) -> None:
    registry.register_prompt(
        name="implement_with_compliance",
        description="End-to-end coding workflow enforcing code reuse (find_reusable), minimal reads, Atomic Compliance Gate, and tests.",
        arguments=[
            {"name": "project_dir", "description": "Absolute path to an approved project folder", "required": True},
            {"name": "task", "description": "Feature or bug fix description", "required": True},
        ],
        handler=_prompt_implement_with_compliance,
    )
    registry.register_prompt(
        name="review_changes",
        description="Inspect current git diff and run deterministic compliance + reuse checks.",
        arguments=[
            {"name": "project_dir", "description": "Absolute path to an approved project folder", "required": True},
        ],
        handler=_prompt_review_changes,
    )
    registry.register_prompt(
        name="fix_failing_tests",
        description="Run tests, inspect failures with minimal context, patch cleanly, and verify green.",
        arguments=[
            {"name": "project_dir", "description": "Absolute path to an approved project folder", "required": True},
        ],
        handler=_prompt_fix_failing_tests,
    )
    registry.register_prompt(
        name="review_mcp_feedback",
        description="Review prioritized AI tool/input feedback hotspots and plan concrete improvements to CodeLeash.",
        arguments=[
            {"name": "tool_name", "description": "Optional tool name to focus on (e.g. apply_patch, job_start)", "required": False},
            {"name": "status", "description": "Feedback status filter: open, triaged, resolved, wontfix, or all (default: open)", "required": False},
        ],
        handler=_prompt_review_mcp_feedback,
    )
    registry.register_prompt(
        name="codeleash_workflow",
        description="Load the cross-client CodeLeash agentic workflow playbook (zero-sandbox, anti-false-disconnect, DAG/Stop-Gate rules).",
        arguments=[
            {"name": "project_dir", "description": "Optional absolute path to an approved project folder", "required": False},
        ],
        handler=_prompt_codeleash_workflow,
    )
    registry.register_prompt(
        name="product_design_review",
        description="Product-driven, customer-driven & Day-2 ops Pre-Mortem design review BEFORE writing any code.",
        arguments=[
            {"name": "project_dir", "description": "Absolute path to an approved project folder", "required": True},
            {"name": "goal", "description": "Product or customer outcome to evaluate", "required": True},
        ],
        handler=_prompt_product_design_review,
    )
