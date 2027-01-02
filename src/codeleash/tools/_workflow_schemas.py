"""MCP tool schema registrations for workflow, conversation, task, governance, and handoff tools."""

from __future__ import annotations

from ..registry import Registry
from ..workflow import (
    AC_STATUSES,
    CONVERSATION_STATUSES,
    CRITIQUE_DECISIONS,
    CRITIQUE_FINDING_STATUSES,
    CRITIQUE_SEVERITIES,
    DONE_WHEN_CHECKS,
    GATE_LEVELS,
    SPEC_STATUSES,
    TASK_PRIORITIES,
    TASK_STATUSES,
    WORKFLOW_MODES,
    WORKFLOW_TEMPLATES,
)

_RW = {"readOnlyHint": False, "destructiveHint": False, "idempotentHint": False, "openWorldHint": False}
_RW_IDEM = {"readOnlyHint": False, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False}
_RO = {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False}
_DESTRUCTIVE = {"readOnlyHint": False, "destructiveHint": True, "idempotentHint": False, "openWorldHint": False}


def register_core_workflow_tools(registry: Registry, handlers: dict[str, object]) -> None:
    registry.register_tool(
        name="workflow_start",
        description=(
            "Start a persistent multi-step agentic coding workflow (implement, bugfix, review, or custom) "
            "in 'linear' or flexible 'dag' mode with built-in circuit breaker, Adaptive Replan, Deterministic Stop-Gates, "
            "and next_action directives. Do not use for single one-line read queries."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "project_dir": {"type": "string"},
                "conversation_id": {"type": "string", "description": "Optional conversation ID to link this workflow to."},
                "goal": {"type": "string", "description": "Concise task goal."},
                "template": {"type": "string", "enum": sorted(WORKFLOW_TEMPLATES.keys()), "default": "implement"},
                "mode": {
                    "type": "string",
                    "enum": list(WORKFLOW_MODES),
                    "default": "linear",
                    "description": "'linear' follows steps sequentially; 'dag' lets the agent reorder or skip soft steps while enforcing depends_on and hard_gate Stop-Gates.",
                },
                "enforce_gates": {
                    "type": "boolean",
                    "description": "When true, steps with done_when require fresh Quality Gate verification before marking done (defaults to true in dag mode, false in linear mode).",
                },
                "max_retries": {"type": "integer", "default": 3, "description": "Circuit breaker retry limit per step (1-6) before pausing to ask the user."},
                "steps": {
                    "type": "array",
                    "description": "Optional custom steps overriding template.",
                    "items": {
                        "type": "object",
                        "properties": {
                            "id": {"type": "string"},
                            "title": {"type": "string"},
                            "instruction": {"type": "string"},
                            "recommended_tools": {"type": "array", "items": {"type": "string"}},
                            "depends_on": {"type": "array", "items": {"type": "string"}},
                            "gate_level": {"type": "string", "enum": list(GATE_LEVELS), "default": "soft"},
                            "done_when": {"type": "array", "items": {"type": "string", "enum": list(DONE_WHEN_CHECKS)}},
                            "target_files": {"type": "array", "items": {"type": "string"}},
                            "ask_user": {"type": "boolean", "default": False},
                        },
                    },
                },
            },
            "required": ["project_dir", "goal"],
        },
        annotations=_RW,
        handler=handlers["workflow_start"],
    )
    registry.register_tool(
        name="workflow_advance",
        description=(
            "Mark a workflow step as 'done', 'failed', 'skipped', or 'reset' and receive the next_action directive. "
            "In DAG mode, pass any ready step_id to reorder work, or skip soft steps with skip_reason; "
            "hard_gate steps and done_when Stop-Gates are enforced deterministically unless user_override=true."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "workflow_id": {"type": "string"},
                "outcome": {"type": "string", "enum": ["done", "failed", "skipped", "reset"], "default": "done"},
                "step_id": {"type": "string", "description": "Target step id (required to reorder in DAG mode; guard in linear mode)."},
                "note": {"type": "string", "description": "Brief summary of what was completed."},
                "skip_reason": {"type": "string", "description": "Audit reason when outcome='skipped' on a soft step."},
                "error": {"type": "string", "description": "Error summary when outcome='failed'."},
                "user_override": {"type": "boolean", "default": False, "description": "Explicit user-approved bypass for hard_gate or Stop-Gate."},
            },
            "required": ["workflow_id"],
        },
        annotations=_RW,
        handler=handlers["workflow_advance"],
    )
    registry.register_tool(
        name="workflow_status",
        description="Inspect active or paused agentic workflows so an AI session can resume right where it left off.",
        input_schema={
            "type": "object",
            "properties": {
                "workflow_id": {"type": "string"},
                "project_dir": {"type": "string"},
                "conversation_id": {"type": "string", "description": "Optional filter by linked conversation ID."},
                "include_completed": {"type": "boolean", "default": False},
                "limit": {"type": "integer", "default": 10},
            },
        },
        annotations=_RO,
        handler=handlers["workflow_status"],
    )


def register_conversation_tools(registry: Registry, handlers: dict[str, object]) -> None:
    registry.register_tool(
        name="conversation_upsert",
        description=(
            "Create or update a persistent AI conversation record (title, summary, status, git_branch, metadata) "
            "scoped to an approved project_dir. Prefer passing the host app's real conversation_id (e.g. Gemini ID or Claude Code session_id); "
            "automatically inherits _meta.conversationId/sessionId, clientInfo.name, and current git branch when omitted."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "project_dir": {"type": "string"},
                "conversation_id": {"type": "string", "description": "Host app's real conversation/session ID (falls back to _meta or auto-generated)."},
                "title": {"type": "string", "description": "Required when creating a new conversation."},
                "summary": {"type": "string", "description": "Current context/handoff summary for resuming later."},
                "status": {"type": "string", "enum": list(CONVERSATION_STATUSES), "default": "active"},
                "git_branch": {"type": "string", "description": "Optional git branch (auto-detected from HEAD if omitted)."},
                "metadata": {"type": "object", "description": "Optional key/value metadata (pr_number, tags, client)."},
                "force_new": {"type": "boolean", "default": False, "description": "Set to true to force creating a brand-new conversation instead of reusing the current session/branch conversation."},
            },
            "required": ["project_dir"],
        },
        annotations=_RW,
        handler=handlers["conversation_upsert"],
    )
    registry.register_tool(
        name="conversation_list",
        description="List or search persistent AI conversations (filterable by project_dir, git branch, status, or query) with task count breakdowns.",
        input_schema={
            "type": "object",
            "properties": {
                "project_dir": {"type": "string"},
                "branch": {"type": "string", "description": "Optional exact git_branch filter for resuming work on a branch."},
                "status": {"type": "string", "enum": ["all", *CONVERSATION_STATUSES]},
                "query": {"type": "string", "description": "Optional substring filter on title, summary, or conversation_id."},
                "limit": {"type": "integer", "default": 20},
            },
        },
        annotations=_RO,
        handler=handlers["conversation_list"],
    )
    registry.register_tool(
        name="conversation_get",
        description="Fetch a conversation record together with all its ordered tasks and linked agentic workflows (supports cross_client=true with project_dir to attach to the Planner's active plan).",
        input_schema={
            "type": "object",
            "properties": {
                "conversation_id": {"type": "string"},
                "project_dir": {"type": "string", "description": "Optional approved project directory for cross-client active plan lookup."},
                "cross_client": {"type": "boolean", "default": False, "description": "When true with project_dir, attach to the active plan on the current repo/branch regardless of client/PID."},
            },
        },
        annotations=_RO,
        handler=handlers["conversation_get"],
    )
    registry.register_tool(
        name="conversation_close",
        description=(
            "Cleanly close or archive a conversation with deterministic resource teardown: stops bound dev services "
            "and background jobs, optionally removes its linked Git worktree (fail-closed if dirty/locked), cleans its "
            "SQLite index, and runs state GC on expired checkpoints/job logs. Supports dry_run=true to preview."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "conversation_id": {"type": "string", "description": "Conversation ID (falls back to _meta.conversationId when omitted)."},
                "status": {"type": "string", "enum": ["completed", "archived"], "default": "completed"},
                "summary": {"type": "string", "description": "Optional final handoff summary."},
                "stop_processes": {"type": "boolean", "default": True, "description": "Stop running services and cancel active jobs bound to this conversation or its worktree."},
                "remove_worktree": {"type": "boolean", "default": False, "description": "Safely remove the conversation's linked managed Git worktree (fail-closed if dirty/locked)."},
                "delete_branch": {"type": "boolean", "default": False, "description": "When remove_worktree=true, also delete the merged branch with safe `git branch -d`."},
                "force_worktree": {"type": "boolean", "default": False, "description": "Force worktree removal even if dirty (default: false)."},
                "run_gc": {"type": "boolean", "default": True, "description": "Run state GC for expired checkpoints, job logs, and orphan SQLite indexes."},
                "dry_run": {"type": "boolean", "default": False, "description": "Preview all teardown actions without mutating anything."},
            },
        },
        annotations=_DESTRUCTIVE,
        handler=handlers["conversation_close"],
    )


def register_task_and_plan_tools(registry: Registry, handlers: dict[str, object]) -> None:
    registry.register_tool(
        name="task_upsert",
        description=(
            "Create a new task or update an existing task inside a conversation (auto-creates the conversation if missing). "
            "Supports DAG dependencies (depends_on), gate_level ('soft' vs 'hard_gate'), auditable skip_reason, "
            "deterministic done_when Stop-Gates, target_files, priority, ordering, and append-only progress notes. "
            "Do NOT use to acquire an executor lease or submit a handoff for review; use task_claim and task_handoff_submit instead."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "project_dir": {"type": "string"},
                "conversation_id": {"type": "string", "description": "Host app's real conversation/session ID (falls back to _meta.conversationId/sessionId)."},
                "task_id": {"type": "string", "description": "Omit to create a new task; pass existing ID to update."},
                "title": {"type": "string", "description": "Required when creating a new task."},
                "description": {"type": "string"},
                "status": {"type": "string", "enum": list(TASK_STATUSES)},
                "priority": {"type": "string", "enum": list(TASK_PRIORITIES)},
                "note": {"type": "string", "description": "Progress note appended to the task's timestamped history."},
                "blocked_reason": {"type": "string"},
                "order_index": {"type": "integer"},
                "git_branch": {"type": "string", "description": "Optional git branch used when auto-creating the parent conversation."},
                "depends_on": {"type": "array", "items": {"type": "string"}, "description": "Prerequisite task_ids that must finish before this task closes."},
                "gate_level": {"type": "string", "enum": list(GATE_LEVELS), "description": "'soft' (agent may skip with reason) or 'hard_gate' (blocks autonomous skip)."},
                "skip_reason": {"type": "string", "description": "Audit reason recorded when status='skipped'."},
                "done_when": {"type": "array", "items": {"type": "string", "enum": list(DONE_WHEN_CHECKS)}, "description": "Deterministic Quality Gate predicates required before status='done'."},
                "target_files": {"type": "array", "items": {"type": "string"}, "description": "Planned relative file paths this task will edit."},
                "assigned_to": {"type": "string", "description": "Target executor/tool/model assigned to implement this task (e.g. 'cursor', 'claude-code', 'codex')."},
                "handoff_notes": {"type": "string", "description": "Structured Planner -> Executor instructions or Executor -> Planner review notes."},
                "user_override": {"type": "boolean", "default": False, "description": "Explicit user-approved override for hard_gate or Stop-Gate."},
            },
            "required": ["project_dir"],
        },
        annotations=_RW,
        handler=handlers["task_upsert"],
    )
    registry.register_tool(
        name="task_list",
        description="Query and filter tasks across a conversation or approved project by status, priority, or keyword. Returns ready_task_ids when scoped to a conversation.",
        input_schema={
            "type": "object",
            "properties": {
                "conversation_id": {"type": "string"},
                "project_dir": {"type": "string"},
                "cross_client": {"type": "boolean", "default": False, "description": "When true with project_dir, list tasks from the active plan on the current repo/branch across clients."},
                "status": {"type": "string", "enum": ["all", *TASK_STATUSES]},
                "priority": {"type": "string", "enum": ["all", *TASK_PRIORITIES]},
                "query": {"type": "string"},
                "limit": {"type": "integer", "default": 50},
            },
        },
        annotations=_RO,
        handler=handlers["task_list"],
    )
    registry.register_tool(
        name="plan_validate",
        description=(
            "Read-only Grounded Plan Pre-Flight: validate a proposed task DAG against real repo files, "
            "symbol import blast radius (missing_impact_files), active .mcp-policy.json rules, and Anti-Rot Bug Memory "
            "before applying edits. Use before starting multi-file changes; does not modify files or workflow state."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "project_dir": {"type": "string"},
                "check_impact": {"type": "boolean", "default": True, "description": "Run symbol/import blast-radius check for existing target_files."},
                "require_user_approval": {"type": "boolean", "default": False, "description": "Explicitly require user approval of the technical solution before editing."},
                "tasks": {
                    "type": "array",
                    "description": "Proposed task list to validate against the repository.",
                    "items": {
                        "type": "object",
                        "properties": {
                            "id": {"type": "string"},
                            "title": {"type": "string"},
                            "depends_on": {"type": "array", "items": {"type": "string"}},
                            "gate_level": {"type": "string", "enum": list(GATE_LEVELS), "default": "soft"},
                            "done_when": {"type": "array", "items": {"type": "string", "enum": list(DONE_WHEN_CHECKS)}},
                            "target_files": {"type": "array", "items": {"type": "string"}},
                        },
                        "required": ["id"],
                    },
                },
            },
            "required": ["project_dir", "tasks"],
        },
        annotations=_RO,
        handler=handlers["plan_validate"],
    )


def register_governance_tools(registry: Registry, handlers: dict[str, object]) -> None:
    registry.register_tool(
        name="spec_upsert",
        description=(
            "Create or update the Product & Requirements Spec + Acceptance Criteria for a conversation (Phase 1 governance). "
            "Captures customer_value, owner_outcome, unhappy_paths, ops_constraints, and testable Acceptance Criteria. "
            "Blocks status='approved' unless at least one testable Acceptance Criterion is defined."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "project_dir": {"type": "string"},
                "conversation_id": {"type": "string", "description": "Conversation ID (falls back to _meta.conversationId)."},
                "problem_statement": {"type": "string"},
                "customer_value": {"type": "string", "description": "Concrete end-user/customer value delivered (in user mental model, not internal engineering terms)."},
                "owner_outcome": {"type": "string", "description": "Business/product owner outcome or metric this change advances."},
                "goals": {"type": "array", "items": {"type": "string"}},
                "non_goals": {"type": "array", "items": {"type": "string"}},
                "constraints": {"type": "array", "items": {"type": "string"}},
                "unhappy_paths": {"type": "array", "items": {"type": "string"}, "description": "End-user unhappy paths to handle cleanly (empty state, offline/slow network, denied permission, legacy data, retries)."},
                "ops_constraints": {"type": "array", "items": {"type": "string"}, "description": "Real-world Day-2 operational constraints (deploy/upgrade compatibility, rollback, timeouts, cost/quota, observability)."},
                "acceptance_criteria": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "id": {"type": "string"},
                            "title": {"type": "string"},
                            "verification": {"type": "string"},
                            "status": {"type": "string", "enum": list(AC_STATUSES), "default": "pending"},
                            "evidence": {"type": "string"},
                            "required": {"type": "boolean", "default": True},
                        },
                        "required": ["title"],
                    },
                },
                "status": {"type": "string", "enum": list(SPEC_STATUSES)},
                "approved_by": {"type": "string"},
            },
            "required": ["project_dir"],
        },
        annotations=_RW_IDEM,
        handler=handlers["spec_upsert"],
    )
    registry.register_tool(
        name="critique_record",
        description=(
            "Record an adversarial Product, Operations & Technical Critique before coding (Phase 2 governance). "
            "Captures owner/customer alignment, Day-2 ops readiness, UX edge cases, simpler alternatives, and Pre-Mortem failure modes. "
            "Fail-closed: refuses decision='approved' while any severity='blocker' finding remains status='open' "
            "(and when require_product_ops_rubric=true or triggered by .mcp-policy.json, requires product_alignment_notes, pre_mortem, and ops_readiness_notes)."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "project_dir": {"type": "string"},
                "conversation_id": {"type": "string"},
                "summary": {"type": "string"},
                "architecture_notes": {"type": "string"},
                "product_alignment_notes": {"type": "string", "description": "How this design serves the owner's product goal and customer mental model."},
                "ops_readiness_notes": {"type": "string", "description": "Day-2 operational reality: upgrade/migration safety, rollback path, resource/timeout limits, observability."},
                "simpler_alternative_considered": {"type": "string", "description": "Simplest alternative considered and why accepted or rejected."},
                "alternatives": {"type": "array", "items": {"type": "string"}},
                "pre_mortem": {"type": "array", "items": {"type": "string"}, "description": "Pre-Mortem scenarios: assume this broke in production 2 weeks after shipping — top concrete ways it failed."},
                "ux_edge_cases": {"type": "array", "items": {"type": "string"}, "description": "End-user edge/unhappy-path states checked."},
                "findings": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "id": {"type": "string"},
                            "category": {"type": "string"},
                            "severity": {"type": "string", "enum": list(CRITIQUE_SEVERITIES)},
                            "description": {"type": "string"},
                            "mitigation": {"type": "string"},
                            "status": {"type": "string", "enum": list(CRITIQUE_FINDING_STATUSES)},
                        },
                        "required": ["description"],
                    },
                },
                "decision": {"type": "string", "enum": list(CRITIQUE_DECISIONS)},
                "require_product_ops_rubric": {"type": "boolean", "default": False, "description": "When true, blocks decision='approved' unless product_alignment_notes, pre_mortem, and ops_readiness_notes are provided."},
            },
            "required": ["project_dir"],
        },
        annotations=_RW_IDEM,
        handler=handlers["critique_record"],
    )
    registry.register_tool(
        name="acceptance_verify",
        description=(
            "Verify Acceptance Criteria against concrete evidence and fresh Quality Gate stamps (Phase 4 sign-off). "
            "Fail-closed if any required criterion is unverified, critique blockers remain open, or Quality Gate (including visual_verified when policy requires it) is stale."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "project_dir": {"type": "string"},
                "conversation_id": {"type": "string"},
                "criteria_updates": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "id": {"type": "string"},
                            "status": {"type": "string", "enum": list(AC_STATUSES)},
                            "evidence": {"type": "string"},
                        },
                        "required": ["id", "status"],
                    },
                },
                "summary": {"type": "string"},
                "signed_off_by": {"type": "string"},
                "require_quality_gate": {"type": "boolean", "default": True},
            },
            "required": ["project_dir"],
        },
        annotations=_RW_IDEM,
        handler=handlers["acceptance_verify"],
    )


def register_handoff_tools(registry: Registry, handlers: dict[str, object]) -> None:
    registry.register_tool(
        name="task_claim",
        description=(
            "Atomically claim a ready task for an executor/model with a time-bounded lease and target_files overlap "
            "conflict protection. Prevents two parallel executors from editing the same task or overlapping files. "
            "Do NOT use to create new tasks; use task_upsert instead."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "project_dir": {"type": "string"},
                "conversation_id": {"type": "string", "description": "Plan conversation ID (auto-attaches cross-client to active repo/branch plan if omitted)."},
                "task_id": {"type": "string"},
                "executor": {"type": "string", "description": "Executor name/model claiming the task (e.g. 'cursor-sonnet', 'claude-code', 'codex').", "examples": ["claude-code", "cursor-sonnet", "codex"]},
                "lease_sec": {"type": "integer", "default": 1800, "description": "Claim lease TTL in seconds (60-14400)."},
                "cross_client": {"type": "boolean", "default": True},
                "force": {"type": "boolean", "default": False, "description": "Override an active lease or file overlap conflict."},
            },
            "required": ["project_dir", "task_id"],
        },
        annotations=_RW,
        handler=handlers["task_claim"],
    )
    registry.register_tool(
        name="task_handoff_submit",
        description=(
            "Release an executor's active lease on a task and hand it back to the Planner (default status='in_review', "
            "or 'blocked'/'pending') with structured handoff_notes for review before closing. "
            "Do NOT use to mark a task fully done without Planner review; use task_upsert(status='done') after review."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "project_dir": {"type": "string"},
                "conversation_id": {"type": "string"},
                "task_id": {"type": "string"},
                "executor": {"type": "string"},
                "next_status": {"type": "string", "enum": ["in_review", "pending", "blocked"], "default": "in_review"},
                "note": {"type": "string", "description": "Short progress note appended to task history."},
                "handoff_notes": {"type": "string", "description": "Detailed handoff summary (changed files, test results, open risks) for Planner review."},
                "cross_client": {"type": "boolean", "default": True},
                "force": {"type": "boolean", "default": False},
            },
            "required": ["project_dir", "task_id"],
        },
        annotations=_RW,
        handler=handlers["task_handoff_submit"],
    )
    registry.register_tool(
        name="plan_handoff_export",
        description=(
            "Export a self-contained Execution Brief (structured JSON + Markdown) for an entire plan or a specific task, "
            "bundling Spec, Acceptance Criteria, Technical Critique, DAG tasks, scoped .mcp-policy.json rules, and Bug Memory "
            "lessons. Optionally writes .agent/handoff/<name>.md for non-MCP tools (Claude Code CLI, Codex, Aider, Cursor)."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "project_dir": {"type": "string"},
                "conversation_id": {"type": "string"},
                "task_id": {"type": "string", "description": "Optional single task_id to scope the brief to one executor assignment."},
                "cross_client": {"type": "boolean", "default": True},
                "include_quality_gate": {"type": "boolean", "default": True},
                "write_file": {"type": "boolean", "default": False, "description": "When true, safely writes .agent/handoff/<filename>.md inside project_dir."},
                "filename": {"type": "string", "description": "Optional filename slug under .agent/handoff/ when write_file=true."},
            },
            "required": ["project_dir"],
        },
        annotations=_RW_IDEM,
        handler=handlers["plan_handoff_export"],
    )
