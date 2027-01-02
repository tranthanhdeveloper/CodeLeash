"""Full-lifecycle governance mixin (Spec, Pre-Mortem Critique, Acceptance Sign-off) for WorkflowStore."""

from __future__ import annotations

import json
import os
import sqlite3
import time
from typing import Any

from .config import redact_secrets
from .workflow_schema import (
    AC_STATUSES,
    CRITIQUE_DECISIONS,
    CRITIQUE_FINDING_STATUSES,
    CRITIQUE_SEVERITIES,
    SPEC_STATUSES,
    _parse_json_str_list,
    _sanitize_str_list,
    build_next_action,
)


class WorkflowGovernanceMixin:
    """Lifecycle Spec, Technical/Product/Ops Critique, and Acceptance Verification methods."""

    def _format_spec(self, row: sqlite3.Row | None) -> dict[str, Any] | None:
        if row is None:
            return None
        keys = set(row.keys())
        try:
            criteria = json.loads(row["acceptance_criteria_json"] or "[]")
        except (TypeError, ValueError):
            criteria = []
        return {
            "conversation_id": row["conversation_id"],
            "project_dir": row["project_dir"],
            "problem_statement": row["problem_statement"],
            "customer_value": row["customer_value"] if "customer_value" in keys else "",
            "owner_outcome": row["owner_outcome"] if "owner_outcome" in keys else "",
            "goals": _parse_json_str_list(row["goals_json"]),
            "non_goals": _parse_json_str_list(row["non_goals_json"]),
            "constraints": _parse_json_str_list(row["constraints_json"]),
            "unhappy_paths": _parse_json_str_list(row["unhappy_paths_json"]) if "unhappy_paths_json" in keys else [],
            "ops_constraints": (
                _parse_json_str_list(row["ops_constraints_json"]) if "ops_constraints_json" in keys else []
            ),
            "acceptance_criteria": criteria if isinstance(criteria, list) else [],
            "status": row["status"],
            "approved_by": row["approved_by"],
            "approved_at": row["approved_at"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    def _format_critique(self, row: sqlite3.Row | None) -> dict[str, Any] | None:
        if row is None:
            return None
        keys = set(row.keys())
        try:
            findings = json.loads(row["findings_json"] or "[]")
        except (TypeError, ValueError):
            findings = []
        findings_list = findings if isinstance(findings, list) else []
        open_blockers = sum(
            1
            for f in findings_list
            if isinstance(f, dict) and f.get("severity") == "blocker" and f.get("status", "open") == "open"
        )
        product_notes = row["product_alignment_notes"] if "product_alignment_notes" in keys else ""
        ops_notes = row["ops_readiness_notes"] if "ops_readiness_notes" in keys else ""
        simpler_alt = row["simpler_alternative_considered"] if "simpler_alternative_considered" in keys else ""
        pre_mortem = _parse_json_str_list(row["pre_mortem_json"]) if "pre_mortem_json" in keys else []
        ux_edges = _parse_json_str_list(row["ux_edge_cases_json"]) if "ux_edge_cases_json" in keys else []
        completeness = {
            "product_alignment": bool((product_notes or "").strip()),
            "pre_mortem": bool(pre_mortem),
            "ux_edge_cases": bool(ux_edges),
            "ops_readiness": bool((ops_notes or "").strip()),
            "simpler_alternative": bool((simpler_alt or "").strip()),
        }
        return {
            "conversation_id": row["conversation_id"],
            "project_dir": row["project_dir"],
            "summary": row["summary"],
            "architecture_notes": row["architecture_notes"],
            "product_alignment_notes": product_notes,
            "ops_readiness_notes": ops_notes,
            "simpler_alternative_considered": simpler_alt,
            "alternatives": _parse_json_str_list(row["alternatives_json"]),
            "pre_mortem": pre_mortem,
            "ux_edge_cases": ux_edges,
            "product_ops_completeness": completeness,
            "findings": findings_list,
            "open_blockers": open_blockers,
            "decision": row["decision"],
            "critique_passed": row["decision"] == "approved" and open_blockers == 0,
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    def _format_acceptance(self, row: sqlite3.Row | None) -> dict[str, Any] | None:
        if row is None:
            return None
        try:
            results = json.loads(row["criteria_results_json"] or "[]")
        except (TypeError, ValueError):
            results = []
        try:
            qg = json.loads(row["quality_gate_snapshot_json"] or "{}")
        except (TypeError, ValueError):
            qg = {}
        return {
            "conversation_id": row["conversation_id"],
            "project_dir": row["project_dir"],
            "status": row["status"],
            "summary": row["summary"],
            "criteria_results": results if isinstance(results, list) else [],
            "quality_gate_snapshot": qg if isinstance(qg, dict) else {},
            "signed_off_by": row["signed_off_by"],
            "signed_off_at": row["signed_off_at"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    def _lifecycle_summary_conn(self, conn: sqlite3.Connection, conversation_id: str) -> dict[str, Any]:
        cid = (conversation_id or "").strip()
        if not cid:
            return {
                "phase": "requirements",
                "spec_approved": False,
                "critique_passed": False,
                "acceptance_passed": False,
                "open_blockers": 0,
                "ac_verified": 0,
                "ac_total": 0,
                "spec": None,
                "critique": None,
                "acceptance": None,
            }
        spec_row = conn.execute("SELECT * FROM lifecycle_specs WHERE conversation_id = ?", (cid,)).fetchone()
        crit_row = conn.execute("SELECT * FROM lifecycle_critiques WHERE conversation_id = ?", (cid,)).fetchone()
        acc_row = conn.execute("SELECT * FROM lifecycle_acceptances WHERE conversation_id = ?", (cid,)).fetchone()

        spec = self._format_spec(spec_row)
        crit = self._format_critique(crit_row)
        acc = self._format_acceptance(acc_row)

        spec_approved = bool(spec and spec["status"] == "approved")
        critique_passed = bool(crit and crit["critique_passed"])
        acceptance_passed = bool(acc and acc["status"] == "passed")
        open_blockers = int(crit["open_blockers"]) if crit else 0
        ac_list = spec["acceptance_criteria"] if spec else []
        ac_total = len(ac_list)
        ac_verified = sum(1 for c in ac_list if isinstance(c, dict) and c.get("status") in {"verified", "waived"})

        conv_row = conn.execute(
            "SELECT status, metadata_json FROM conversations WHERE conversation_id = ?", (cid,)
        ).fetchone()
        conv_status = str(conv_row["status"] or "") if conv_row else ""
        conv_closed = conv_status in {"completed", "archived"}

        metrics_patches = 0
        metrics_passed_tests = 0
        metrics_commits = False
        try:
            mrow = conn.execute(
                "SELECT total_patches, passed_test_runs, commits_json FROM conversation_metrics WHERE conversation_id = ?",
                (cid,),
            ).fetchone()
            if mrow:
                metrics_patches = int(mrow["total_patches"] or 0)
                metrics_passed_tests = int(mrow["passed_test_runs"] or 0)
                raw_commits = json.loads(mrow["commits_json"] or "[]")
                metrics_commits = isinstance(raw_commits, list) and len(raw_commits) > 0
        except Exception:
            pass

        wf_rows = conn.execute(
            "SELECT status, steps_json FROM workflows WHERE conversation_id = ? ORDER BY updated_at DESC",
            (cid,),
        ).fetchall()
        has_workflow = bool(wf_rows)
        done_step_ids: set[str] = set()
        any_wf_completed = False
        for wr in wf_rows:
            if wr["status"] == "completed":
                any_wf_completed = True
            try:
                for st in json.loads(wr["steps_json"] or "[]"):
                    if isinstance(st, dict) and st.get("status") == "done":
                        done_step_ids.add(str(st.get("id") or ""))
            except Exception:
                pass

        subagent_review_passed = "subagent_review" in done_step_ids
        code_started = bool(
            (done_step_ids & {"implement_patch", "patch", "localize", "reproduce", "discover"})
            or metrics_patches > 0
            or metrics_commits
            or conv_closed
        )
        code_verify_passed = bool(
            acceptance_passed
            or any_wf_completed
            or ({"verify", "compliance_audit"} <= done_step_ids)
            or ("verify_fix" in done_step_ids)
            or metrics_passed_tests > 0
            or (conv_closed and open_blockers == 0)
        )
        requirements_ok = bool(spec_approved or has_workflow or code_started or conv_closed)
        critique_or_review_ok = bool(
            critique_passed
            or subagent_review_passed
            or (conv_closed and open_blockers == 0)
        )
        acceptance_or_done_ok = bool(
            acceptance_passed
            or (conv_closed and open_blockers == 0)
        )

        if acceptance_or_done_ok:
            phase = "accepted"
        elif code_verify_passed or code_started:
            phase = "delivery"
        elif critique_or_review_ok:
            phase = "delivery"
        elif requirements_ok:
            phase = "critique"
        else:
            phase = "requirements"

        return {
            "phase": phase,
            "spec_approved": spec_approved,
            "critique_passed": critique_passed,
            "acceptance_passed": acceptance_passed,
            "requirements_ok": requirements_ok,
            "critique_or_review_ok": critique_or_review_ok,
            "code_verify_passed": code_verify_passed,
            "subagent_review_passed": subagent_review_passed,
            "acceptance_or_done_ok": acceptance_or_done_ok,
            "open_blockers": open_blockers,
            "ac_verified": ac_verified,
            "ac_total": ac_total,
            "spec": spec,
            "critique": crit,
            "acceptance": acc,
        }

    def get_lifecycle(self, *, conversation_id: str) -> dict[str, Any]:
        conn = self._connect()
        try:
            summary = self._lifecycle_summary_conn(conn, conversation_id)
        finally:
            conn.close()
        return {"ok": True, "conversation_id": conversation_id.strip(), "lifecycle": summary}

    def upsert_spec(
        self,
        *,
        project_dir: str,
        conversation_id: str,
        problem_statement: str | None = None,
        customer_value: str | None = None,
        owner_outcome: str | None = None,
        goals: list[str] | None = None,
        non_goals: list[str] | None = None,
        constraints: list[str] | None = None,
        unhappy_paths: list[str] | None = None,
        ops_constraints: list[str] | None = None,
        acceptance_criteria: list[dict[str, Any]] | None = None,
        status: str | None = None,
        approved_by: str | None = None,
    ) -> dict[str, Any]:
        norm_dir = os.path.realpath(project_dir)
        cid = (conversation_id or "").strip()[:128]
        if not cid:
            raise ValueError("Missing required parameter: conversation_id.")
        clean_status = (status or "").strip().lower() if status is not None else None
        if clean_status is not None and clean_status not in SPEC_STATUSES:
            raise ValueError(f"status must be one of: {', '.join(SPEC_STATUSES)}.")

        now = time.time()
        conn = self._connect()
        try:
            self._ensure_conversation_row(conn, cid=cid, norm_dir=norm_dir, title=(problem_statement or f"Spec {cid}")[:120], now=now)
            existing = conn.execute("SELECT * FROM lifecycle_specs WHERE conversation_id = ?", (cid,)).fetchone()
            prev = self._format_spec(existing) or {}

            eff_problem = redact_secrets(problem_statement.strip())[:2000] if problem_statement is not None else str(prev.get("problem_statement") or "")
            eff_customer_value = redact_secrets(customer_value.strip())[:1000] if customer_value is not None else str(prev.get("customer_value") or "")
            eff_owner_outcome = redact_secrets(owner_outcome.strip())[:1000] if owner_outcome is not None else str(prev.get("owner_outcome") or "")
            eff_goals = _sanitize_str_list(goals)[:25] if goals is not None else list(prev.get("goals") or [])
            eff_non_goals = _sanitize_str_list(non_goals)[:25] if non_goals is not None else list(prev.get("non_goals") or [])
            eff_constraints = _sanitize_str_list(constraints)[:25] if constraints is not None else list(prev.get("constraints") or [])
            eff_unhappy = _sanitize_str_list(unhappy_paths, max_items=20, max_len=300) if unhappy_paths is not None else list(prev.get("unhappy_paths") or [])
            eff_ops = _sanitize_str_list(ops_constraints, max_items=20, max_len=300) if ops_constraints is not None else list(prev.get("ops_constraints") or [])

            if acceptance_criteria is not None:
                norm_ac: list[dict[str, Any]] = []
                for idx, raw_item in enumerate(acceptance_criteria[:40], start=1):
                    if not isinstance(raw_item, dict):
                        continue
                    ac_id = str(raw_item.get("id") or f"AC-{idx}").strip()[:40]
                    title = redact_secrets(str(raw_item.get("title") or raw_item.get("description") or "").strip())[:300]
                    if not title:
                        raise ValueError(f"Acceptance criterion '{ac_id}' requires a non-empty title.")
                    ac_st = str(raw_item.get("status") or "pending").strip().lower()
                    if ac_st not in AC_STATUSES:
                        raise ValueError(f"Acceptance criterion '{ac_id}' status must be one of: {', '.join(AC_STATUSES)}.")
                    norm_ac.append(
                        {
                            "id": ac_id,
                            "title": title,
                            "verification": redact_secrets(str(raw_item.get("verification") or "automated_test").strip())[:200],
                            "status": ac_st,
                            "evidence": redact_secrets(str(raw_item.get("evidence") or "").strip())[:400],
                            "required": bool(raw_item.get("required", True)),
                        }
                    )
                eff_ac = norm_ac
            else:
                eff_ac = list(prev.get("acceptance_criteria") or [])

            eff_status = clean_status or str(prev.get("status") or "draft")
            if eff_status == "approved" and not eff_ac:
                return {
                    "ok": False,
                    "blocked": True,
                    "error": "Cannot approve Requirements Spec without at least one testable acceptance criterion.",
                }
            eff_approved_by = redact_secrets((approved_by or "").strip())[:100] if approved_by is not None else str(prev.get("approved_by") or "")
            eff_approved_at = now if eff_status == "approved" else prev.get("approved_at")

            if existing is None:
                conn.execute(
                    """
                    INSERT INTO lifecycle_specs
                    (conversation_id, project_dir, problem_statement, customer_value, owner_outcome,
                     goals_json, non_goals_json, constraints_json, unhappy_paths_json, ops_constraints_json,
                     acceptance_criteria_json, status, approved_by, approved_at, created_at, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        cid,
                        norm_dir,
                        eff_problem,
                        eff_customer_value,
                        eff_owner_outcome,
                        json.dumps(eff_goals),
                        json.dumps(eff_non_goals),
                        json.dumps(eff_constraints),
                        json.dumps(eff_unhappy),
                        json.dumps(eff_ops),
                        json.dumps(eff_ac),
                        eff_status,
                        eff_approved_by,
                        eff_approved_at,
                        now,
                        now,
                    ),
                )
            else:
                conn.execute(
                    """
                    UPDATE lifecycle_specs
                    SET problem_statement = ?, customer_value = ?, owner_outcome = ?,
                        goals_json = ?, non_goals_json = ?, constraints_json = ?,
                        unhappy_paths_json = ?, ops_constraints_json = ?,
                        acceptance_criteria_json = ?, status = ?, approved_by = ?, approved_at = ?, updated_at = ?
                    WHERE conversation_id = ?
                    """,
                    (
                        eff_problem,
                        eff_customer_value,
                        eff_owner_outcome,
                        json.dumps(eff_goals),
                        json.dumps(eff_non_goals),
                        json.dumps(eff_constraints),
                        json.dumps(eff_unhappy),
                        json.dumps(eff_ops),
                        json.dumps(eff_ac),
                        eff_status,
                        eff_approved_by,
                        eff_approved_at,
                        now,
                        cid,
                    ),
                )
            conn.execute("UPDATE conversations SET updated_at = ? WHERE conversation_id = ?", (now, cid))
            conn.commit()
            lc = self._lifecycle_summary_conn(conn, cid)
        finally:
            conn.close()
        return {
            "ok": True,
            "spec": lc["spec"],
            "lifecycle": lc,
            "next_action": build_next_action(
                action="plan_and_critique" if lc["spec_approved"] else "approve_spec",
                ask_user=False,
                recommended_tools=["plan_validate", "critique_record"] if lc["spec_approved"] else ["spec_upsert"],
                reason=(
                    "Requirements Spec approved. Proceed to plan_validate and technical critique (critique_record)."
                    if lc["spec_approved"]
                    else "Requirements Spec saved as draft. Finalize Acceptance Criteria and set status='approved'."
                ),
            ),
        }

    def record_critique(
        self,
        *,
        project_dir: str,
        conversation_id: str,
        summary: str | None = None,
        architecture_notes: str | None = None,
        product_alignment_notes: str | None = None,
        ops_readiness_notes: str | None = None,
        simpler_alternative_considered: str | None = None,
        alternatives: list[str] | None = None,
        pre_mortem: list[str] | None = None,
        ux_edge_cases: list[str] | None = None,
        findings: list[dict[str, Any]] | None = None,
        decision: str | None = None,
        require_product_ops_rubric: bool = False,
    ) -> dict[str, Any]:
        norm_dir = os.path.realpath(project_dir)
        cid = (conversation_id or "").strip()[:128]
        if not cid:
            raise ValueError("Missing required parameter: conversation_id.")
        clean_decision = (decision or "").strip().lower() if decision is not None else None
        if clean_decision is not None and clean_decision not in CRITIQUE_DECISIONS:
            raise ValueError(f"decision must be one of: {', '.join(CRITIQUE_DECISIONS)}.")

        now = time.time()
        conn = self._connect()
        try:
            self._ensure_conversation_row(conn, cid=cid, norm_dir=norm_dir, title=f"Critique {cid}", now=now)
            existing = conn.execute("SELECT * FROM lifecycle_critiques WHERE conversation_id = ?", (cid,)).fetchone()
            prev = self._format_critique(existing) or {}

            eff_summary = redact_secrets(summary.strip())[:1500] if summary is not None else str(prev.get("summary") or "")
            eff_arch = redact_secrets(architecture_notes.strip())[:2500] if architecture_notes is not None else str(prev.get("architecture_notes") or "")
            eff_prod = redact_secrets(product_alignment_notes.strip())[:2000] if product_alignment_notes is not None else str(prev.get("product_alignment_notes") or "")
            eff_ops = redact_secrets(ops_readiness_notes.strip())[:2000] if ops_readiness_notes is not None else str(prev.get("ops_readiness_notes") or "")
            eff_simpler = redact_secrets(simpler_alternative_considered.strip())[:1000] if simpler_alternative_considered is not None else str(prev.get("simpler_alternative_considered") or "")
            eff_alts = _sanitize_str_list(alternatives)[:15] if alternatives is not None else list(prev.get("alternatives") or [])
            eff_premortem = _sanitize_str_list(pre_mortem, max_items=15, max_len=350) if pre_mortem is not None else list(prev.get("pre_mortem") or [])
            eff_ux = _sanitize_str_list(ux_edge_cases, max_items=15, max_len=300) if ux_edge_cases is not None else list(prev.get("ux_edge_cases") or [])

            if findings is not None:
                norm_findings: list[dict[str, Any]] = []
                for idx, raw_f in enumerate(findings[:50], start=1):
                    if not isinstance(raw_f, dict):
                        continue
                    fid = str(raw_f.get("id") or f"CR-{idx}").strip()[:40]
                    sev = str(raw_f.get("severity") or "major").strip().lower()
                    if sev not in CRITIQUE_SEVERITIES:
                        raise ValueError(f"Finding '{fid}' severity must be one of: {', '.join(CRITIQUE_SEVERITIES)}.")
                    fst = str(raw_f.get("status") or "open").strip().lower()
                    if fst not in CRITIQUE_FINDING_STATUSES:
                        raise ValueError(f"Finding '{fid}' status must be one of: {', '.join(CRITIQUE_FINDING_STATUSES)}.")
                    desc = redact_secrets(str(raw_f.get("description") or "").strip())[:500]
                    if not desc:
                        raise ValueError(f"Finding '{fid}' requires a non-empty description.")
                    norm_findings.append(
                        {
                            "id": fid,
                            "category": redact_secrets(str(raw_f.get("category") or "architecture").strip())[:60],
                            "severity": sev,
                            "description": desc,
                            "mitigation": redact_secrets(str(raw_f.get("mitigation") or "").strip())[:400],
                            "status": fst,
                        }
                    )
                eff_findings = norm_findings
            else:
                eff_findings = list(prev.get("findings") or [])

            eff_decision = clean_decision or str(prev.get("decision") or "pending")
            open_blockers = [
                f for f in eff_findings if f.get("severity") == "blocker" and f.get("status", "open") == "open"
            ]
            if eff_decision == "approved" and open_blockers:
                return {
                    "ok": False,
                    "blocked": True,
                    "open_blockers": open_blockers,
                    "error": (
                        f"Cannot approve technical critique while {len(open_blockers)} blocker finding(s) remain open: "
                        f"{[b['id'] for b in open_blockers]}. Resolve or mitigate them first."
                    ),
                }

            missing_lenses: list[str] = []
            if not eff_prod:
                missing_lenses.append("product_alignment_notes")
            if not eff_premortem:
                missing_lenses.append("pre_mortem")
            if not eff_ux:
                missing_lenses.append("ux_edge_cases")
            if not eff_ops:
                missing_lenses.append("ops_readiness_notes")

            if require_product_ops_rubric and eff_decision == "approved":
                required_missing = [m for m in ("product_alignment_notes", "pre_mortem", "ops_readiness_notes") if m in missing_lenses]
                if required_missing:
                    return {
                        "ok": False,
                        "blocked": True,
                        "missing_rubric_fields": required_missing,
                        "error": (
                            "Cannot approve critique with require_product_ops_rubric=true while Product/Ops fields are empty: "
                            f"{required_missing}. Document owner/customer alignment, Day-2 ops readiness, and at least one pre-mortem failure scenario."
                        ),
                    }

            if existing is None:
                conn.execute(
                    """
                    INSERT INTO lifecycle_critiques
                    (conversation_id, project_dir, summary, architecture_notes,
                     product_alignment_notes, ops_readiness_notes, simpler_alternative_considered,
                     alternatives_json, pre_mortem_json, ux_edge_cases_json, findings_json,
                     decision, created_at, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        cid,
                        norm_dir,
                        eff_summary,
                        eff_arch,
                        eff_prod,
                        eff_ops,
                        eff_simpler,
                        json.dumps(eff_alts),
                        json.dumps(eff_premortem),
                        json.dumps(eff_ux),
                        json.dumps(eff_findings),
                        eff_decision,
                        now,
                        now,
                    ),
                )
            else:
                conn.execute(
                    """
                    UPDATE lifecycle_critiques
                    SET summary = ?, architecture_notes = ?,
                        product_alignment_notes = ?, ops_readiness_notes = ?, simpler_alternative_considered = ?,
                        alternatives_json = ?, pre_mortem_json = ?, ux_edge_cases_json = ?,
                        findings_json = ?, decision = ?, updated_at = ?
                    WHERE conversation_id = ?
                    """,
                    (
                        eff_summary,
                        eff_arch,
                        eff_prod,
                        eff_ops,
                        eff_simpler,
                        json.dumps(eff_alts),
                        json.dumps(eff_premortem),
                        json.dumps(eff_ux),
                        json.dumps(eff_findings),
                        eff_decision,
                        now,
                        cid,
                    ),
                )
            conn.execute("UPDATE conversations SET updated_at = ? WHERE conversation_id = ?", (now, cid))
            conn.commit()
            lc = self._lifecycle_summary_conn(conn, cid)
        finally:
            conn.close()
        blindspot_warnings = [
            f"Missing Product/Ops lens '{m}' — consider documenting it before coding to avoid product or Day-2 operational blindspots."
            for m in missing_lenses
        ]
        return {
            "ok": True,
            "critique": lc["critique"],
            "blindspot_warnings": blindspot_warnings,
            "lifecycle": lc,
            "next_action": build_next_action(
                action="implement" if lc["critique_passed"] else "resolve_critique",
                ask_user=False,
                recommended_tools=["apply_patch", "apply_batch_patch"] if lc["critique_passed"] else ["critique_record"],
                reason=(
                    "Technical critique approved with 0 open blockers. Proceed to implementation."
                    if lc["critique_passed"]
                    else "Address open critique findings before approving technical design."
                ),
            ),
        }

    def verify_acceptance(
        self,
        *,
        project_dir: str,
        conversation_id: str,
        criteria_updates: list[dict[str, Any]] | None = None,
        summary: str = "",
        signed_off_by: str = "",
        require_quality_gate: bool = True,
        gate_status: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        norm_dir = os.path.realpath(project_dir)
        cid = (conversation_id or "").strip()[:128]
        if not cid:
            raise ValueError("Missing required parameter: conversation_id.")

        now = time.time()
        conn = self._connect()
        try:
            self._ensure_conversation_row(conn, cid=cid, norm_dir=norm_dir, title=f"Acceptance {cid}", now=now)
            spec_row = conn.execute("SELECT * FROM lifecycle_specs WHERE conversation_id = ?", (cid,)).fetchone()
            spec = self._format_spec(spec_row)
            if spec is None or not spec.get("acceptance_criteria"):
                return {
                    "ok": False,
                    "blocked": True,
                    "error": "No Requirements Spec with Acceptance Criteria found. Call spec_upsert first.",
                }

            criteria = [dict(c) for c in spec["acceptance_criteria"]]
            if criteria_updates:
                by_id = {str(c.get("id")): c for c in criteria}
                for upd in criteria_updates:
                    if not isinstance(upd, dict):
                        continue
                    ac_id = str(upd.get("id") or "").strip()
                    if ac_id not in by_id:
                        raise ValueError(f"Unknown acceptance criterion id '{ac_id}'.")
                    new_st = str(upd.get("status") or by_id[ac_id].get("status") or "pending").strip().lower()
                    if new_st not in AC_STATUSES:
                        raise ValueError(f"Acceptance criterion '{ac_id}' status must be one of: {', '.join(AC_STATUSES)}.")
                    by_id[ac_id]["status"] = new_st
                    if "evidence" in upd and upd["evidence"] is not None:
                        by_id[ac_id]["evidence"] = redact_secrets(str(upd["evidence"]).strip())[:400]
                conn.execute(
                    "UPDATE lifecycle_specs SET acceptance_criteria_json = ?, updated_at = ? WHERE conversation_id = ?",
                    (json.dumps(criteria), now, cid),
                )

            missing_criteria = [
                c
                for c in criteria
                if c.get("required", True) and c.get("status") not in {"verified", "waived"}
            ]
            crit_row = conn.execute("SELECT * FROM lifecycle_critiques WHERE conversation_id = ?", (cid,)).fetchone()
            crit = self._format_critique(crit_row)
            open_blockers = int(crit["open_blockers"]) if crit else 0

            qg = gate_status or {}
            qg_missing: list[str] = []
            if require_quality_gate:
                if not qg.get("compliance_verified"):
                    qg_missing.append("compliance_verified")
                if not qg.get("tests_verified"):
                    qg_missing.append("tests_verified")
                if qg.get("visual_verification_required") and not qg.get("visual_verified"):
                    qg_missing.append("visual_verified")

            blockers: list[str] = []
            if missing_criteria:
                blockers.append(
                    f"Unverified required Acceptance Criteria: {[c['id'] for c in missing_criteria]}"
                )
            if open_blockers > 0:
                blockers.append(f"{open_blockers} open blocker finding(s) in technical critique")
            if qg_missing:
                blockers.append(f"Quality Gate missing fresh stamps: {qg_missing}")

            acc_status = "blocked" if blockers else "passed"
            clean_summary = redact_secrets((summary or "").strip())[:1500]
            clean_signer = redact_secrets((signed_off_by or "").strip())[:100]
            signed_at = now if acc_status == "passed" else None

            existing_acc = conn.execute("SELECT 1 FROM lifecycle_acceptances WHERE conversation_id = ?", (cid,)).fetchone()
            if existing_acc is None:
                conn.execute(
                    """
                    INSERT INTO lifecycle_acceptances
                    (conversation_id, project_dir, status, summary, criteria_results_json, quality_gate_snapshot_json,
                     signed_off_by, signed_off_at, created_at, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        cid,
                        norm_dir,
                        acc_status,
                        clean_summary,
                        json.dumps(criteria),
                        json.dumps(qg),
                        clean_signer,
                        signed_at,
                        now,
                        now,
                    ),
                )
            else:
                conn.execute(
                    """
                    UPDATE lifecycle_acceptances
                    SET status = ?, summary = ?, criteria_results_json = ?, quality_gate_snapshot_json = ?,
                        signed_off_by = ?, signed_off_at = ?, updated_at = ?
                    WHERE conversation_id = ?
                    """,
                    (
                        acc_status,
                        clean_summary,
                        json.dumps(criteria),
                        json.dumps(qg),
                        clean_signer,
                        signed_at,
                        now,
                        cid,
                    ),
                )
            conn.execute("UPDATE conversations SET updated_at = ? WHERE conversation_id = ?", (now, cid))
            conn.commit()
            lc = self._lifecycle_summary_conn(conn, cid)
        finally:
            conn.close()

        if blockers:
            return {
                "ok": False,
                "blocked": True,
                "blockers": blockers,
                "missing_criteria": missing_criteria,
                "quality_gate_missing": qg_missing,
                "acceptance": lc["acceptance"],
                "lifecycle": lc,
                "error": "Acceptance Gate blocked: " + "; ".join(blockers),
            }
        return {
            "ok": True,
            "blocked": False,
            "acceptance": lc["acceptance"],
            "lifecycle": lc,
            "next_action": build_next_action(
                action="report_to_user",
                ask_user=False,
                recommended_tools=["git_inspect", "git_commit"],
                reason="All Acceptance Criteria verified and Quality Gate is green. Ready to commit and report.",
            ),
        }
