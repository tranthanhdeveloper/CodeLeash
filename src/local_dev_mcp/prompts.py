"""Built-in MCP workflow prompts for compliant, token-efficient coding in ChatGPT & Claude Desktop."""

from __future__ import annotations

from typing import Any

from .registry import Registry


def _prompt_implement_with_compliance(args: dict[str, Any]) -> list[dict[str, Any]]:
    project_dir = args.get("project_dir", "<project_dir>")
    task = args.get("task", "Describe the feature or bug fix")
    text = (
        f"You are working on `{project_dir}` using CodeLeash.\n"
        f"Task: {task}\n\n"
        "Follow this autonomous, token-efficient, compliance-first workflow strictly:\n"
        "0. Call `workflow_start(project_dir, goal, template='implement')` and follow each returned `next_action`. "
        "Whenever any tool returns `next_action` with `ask_user: false`, execute the next step automatically WITHOUT stopping to ask the user. "
        "Only pause to ask the user when `requires_user_decision: true`, `ask_user: true`, or before destructive/external actions like `git_push`.\n"
        "1. Call `list_policies` and `detect_project` once to know active rules and stack.\n"
        "2. Before writing any helper or utility, call `find_reusable` with relevant keywords to reuse existing code.\n"
        "3. Use `get_file_outline` before `read_file` so you only read the exact line ranges needed.\n"
        "4. Before editing shared symbols, call `get_symbol_impact` to check blast radius.\n"
        "5. Apply changes with `apply_patch` (keep `verify_compliance: true`). If the Atomic Gate rejects a patch, fix every reported violation using the suggested replacement.\n"
        "6. Run relevant tests/lint (`run_verify`, `node_test`, `node_lint_typecheck`, or `xcode_test`) and finish with `check_compliance`. "
        "For long-running commands (>30s, such as `docker build` with full test suites or `xcodebuild test`), use `job_start` + `job_status(wait_sec=12)` to avoid desktop MCP client RPC timeouts.\n"
        "7. Advance steps with `workflow_advance`. If any MCP tool schema, error message, output verbosity, or input validation caused friction or retries, call `submit_tool_feedback` briefly at the end."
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
