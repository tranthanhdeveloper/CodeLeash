"""Zero-dependency Token Savings Meter & Claude Code / Antigravity Comparator.

Measures two strictly separated layers of token efficiency:
1. ``direct_measured``: Deterministic byte-level savings captured directly at the
   MCP tool boundary (``get_file_outline`` vs full file, ``read_file`` slice vs
   full file, ``job_status``/``run_verify`` compressed tail vs full log,
   lockfile-filtered git diffs, and ``--profile auto`` schema overhead).
2. ``estimated_avoided_rework``: Explicitly separated estimate of blind retry
   turns prevented by atomic rollback, compliance blocks, and 2-retry escalation.

Also parses real Claude Code JSONL session logs (``~/.claude/projects/*/*.jsonl``)
and compares Arm A (raw client) vs Arm B (with CodeLeash) benchmark runs.
"""

from __future__ import annotations

import json
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Iterable, Optional

BYTES_PER_TOKEN: float = 4.0
ESTIMATED_TOKENS_PER_AVOIDED_REWORK: int = 2500

# Published approximate USD per 1M tokens (used ONLY when a log omits costUSD)
_DEFAULT_PRICING_PER_M: dict[str, tuple[float, float, float, float]] = {
    # (input, output, cache_read, cache_write)
    "claude-sonnet": (3.0, 15.0, 0.30, 3.75),
    "claude-opus": (15.0, 75.0, 1.50, 18.75),
    "claude-haiku": (0.80, 4.0, 0.08, 1.0),
}


def estimate_tokens(byte_count: int) -> int:
    """Convert UTF-8 byte count to approximate token count (bytes / 4)."""
    if byte_count <= 0:
        return 0
    return int(round(byte_count / BYTES_PER_TOKEN))


def _safe_file_size(raw_path: Any, project_dir: Any = None) -> int:
    if not isinstance(raw_path, str) or not raw_path.strip():
        return 0
    try:
        p = Path(raw_path.strip())
        if not p.is_absolute() and isinstance(project_dir, str) and project_dir.strip():
            p = Path(project_dir.strip()) / p
        if p.is_file():
            return int(p.stat().st_size)
    except OSError:
        return 0
    return 0


def _count_rule_in_collection(container: Any, rule_id: str) -> int:
    count = 0
    if isinstance(container, list):
        for item in container:
            if isinstance(item, dict) and item.get("rule_id") == rule_id:
                count += 1
    elif isinstance(container, dict):
        for items in container.values():
            if isinstance(items, list):
                for item in items:
                    if isinstance(item, dict) and item.get("rule_id") == rule_id:
                        count += 1
    return count


def _count_duplicate_findings(payload: dict[str, Any]) -> tuple[int, int]:
    """Return (duplicate_warnings, duplicate_blocks) from compliance/editor payloads."""
    rule_id = "code-reuse-duplicate"
    warns = _count_rule_in_collection(payload.get("warnings"), rule_id) + _count_rule_in_collection(
        payload.get("warnings_by_file"), rule_id
    )
    blocks = _count_rule_in_collection(payload.get("errors"), rule_id) + _count_rule_in_collection(
        payload.get("errors_by_file"), rule_id
    )
    return warns, blocks


def measure_tool_call_savings(
    tool_name: str,
    arguments: dict[str, Any] | None,
    clean_payload: Any,
    response_bytes: int,
    *,
    active_schema_bytes: int = 0,
    full_schema_bytes: int = 0,
) -> dict[str, Any]:
    """Compute deterministic per-call byte/token savings for audit logging.

    Designed for <0.5ms overhead and fail-safe execution (never raises).
    """
    args = arguments if isinstance(arguments, dict) else {}
    payload = clean_payload if isinstance(clean_payload, dict) else {}
    resp_bytes = max(0, int(response_bytes))
    baseline_bytes = resp_bytes
    category = "other"

    if tool_name == "get_file_outline":
        category = "outline"
        fsize = _safe_file_size(args.get("file_path"), args.get("project_dir"))
        if fsize > resp_bytes:
            baseline_bytes = fsize
    elif tool_name == "read_file":
        fsize = int(payload.get("file_size_bytes") or 0)
        if fsize <= 0:
            fsize = _safe_file_size(args.get("file_path"), args.get("project_dir"))
        if fsize > resp_bytes and (args.get("start_line") is not None or args.get("end_line") is not None):
            category = "scoped_read"
            baseline_bytes = fsize
        else:
            category = "read_full"
    elif tool_name in {"job_status", "job_start", "run_verify"}:
        category = "log_compression"
        log_size = _safe_file_size(payload.get("log_path"))
        if log_size > resp_bytes:
            baseline_bytes = log_size
    elif tool_name in {"git_inspect", "git_show", "github_pr_diff"}:
        category = "diff_filter"
        raw_diff_bytes = int(payload.get("raw_diff_bytes") or 0)
        if raw_diff_bytes > resp_bytes:
            baseline_bytes = raw_diff_bytes
    elif tool_name in {"find_reusable", "get_symbol_impact", "grep_code", "find_files"}:
        category = "code_search"

    direct_saved_bytes = max(0, baseline_bytes - resp_bytes)
    schema_saved_bytes = max(0, int(full_schema_bytes) - int(active_schema_bytes)) if full_schema_bytes > 0 else 0

    avoided_rework_event: Optional[str] = None
    if payload.get("rolled_back") is True or payload.get("rollback_performed") is True:
        avoided_rework_event = "atomic_rollback"
    elif payload.get("retry_budget_exhausted") is True or (
        isinstance(payload.get("retry_budget"), dict)
        and payload["retry_budget"].get("retry_budget_exhausted") is True
    ):
        avoided_rework_event = "retry_budget_cap"
    elif payload.get("quality_gate_blocked") is True or payload.get("error_code") == "OPERATIONAL_GUARD_BLOCKED":
        avoided_rework_event = "guard_block"

    result: dict[str, Any] = {
        "response_bytes": resp_bytes,
        "baseline_bytes": baseline_bytes,
        "direct_saved_tokens": estimate_tokens(direct_saved_bytes),
        "schema_saved_tokens": estimate_tokens(schema_saved_bytes),
        "saving_category": category,
    }
    if avoided_rework_event:
        result["avoided_rework_event"] = avoided_rework_event
    dup_warns, dup_blocks = _count_duplicate_findings(payload)
    if dup_warns > 0:
        result["duplicate_warnings"] = dup_warns
    if dup_blocks > 0:
        result["duplicate_blocks"] = dup_blocks
    if tool_name == "find_reusable" and payload.get("ok") is True:
        result["reusable_lookup"] = True
    return result


def _parse_iso_timestamp(raw: Any) -> float:
    if isinstance(raw, (int, float)):
        return float(raw)
    if not isinstance(raw, str) or not raw.strip():
        return 0.0
    text = raw.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        return datetime.fromisoformat(text).timestamp()
    except ValueError:
        return 0.0


def _estimate_model_cost_usd(
    model_name: str,
    input_tokens: int,
    output_tokens: int,
    cache_read: int,
    cache_write: int,
) -> float:
    low = (model_name or "").lower()
    rates = _DEFAULT_PRICING_PER_M["claude-sonnet"]
    for prefix, cand in _DEFAULT_PRICING_PER_M.items():
        if prefix in low:
            rates = cand
            break
    in_r, out_r, cr_r, cw_r = rates
    cost = (
        (input_tokens * in_r)
        + (output_tokens * out_r)
        + (cache_read * cr_r)
        + (cache_write * cw_r)
    ) / 1_000_000.0
    return round(cost, 6)


def _scan_claude_session_file(path: Path) -> Optional[dict[str, Any]]:
    input_tokens = 0
    output_tokens = 0
    cache_read = 0
    cache_write = 0
    reported_cost = 0.0
    has_reported_cost = False
    turns = 0
    used_codeleash = False
    model_name = ""
    cwd_hint = ""
    latest_ts = 0.0

    try:
        with path.open("r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    rec = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if not isinstance(rec, dict):
                    continue
                ts = _parse_iso_timestamp(rec.get("timestamp"))
                if ts > latest_ts:
                    latest_ts = ts
                if not cwd_hint and isinstance(rec.get("cwd"), str):
                    cwd_hint = rec["cwd"]
                if isinstance(rec.get("costUSD"), (int, float)):
                    reported_cost += float(rec["costUSD"])
                    has_reported_cost = True
                msg = rec.get("message") if isinstance(rec.get("message"), dict) else rec
                if isinstance(msg.get("model"), str) and not model_name:
                    model_name = msg["model"]
                content = msg.get("content")
                if isinstance(content, list):
                    for block in content:
                        if isinstance(block, dict) and block.get("type") == "tool_use":
                            tname = str(block.get("name") or "").lower()
                            if "codeleash" in tname:
                                used_codeleash = True
                usage = msg.get("usage") if isinstance(msg.get("usage"), dict) else None
                if usage:
                    in_t = int(usage.get("input_tokens") or 0)
                    out_t = int(usage.get("output_tokens") or 0)
                    cr_t = int(usage.get("cache_read_input_tokens") or 0)
                    cw_t = int(usage.get("cache_creation_input_tokens") or 0)
                    if in_t or out_t or cr_t or cw_t:
                        turns += 1
                        input_tokens += in_t
                        output_tokens += out_t
                        cache_read += cr_t
                        cache_write += cw_t
    except OSError:
        return None

    if turns == 0:
        return None
    if latest_ts <= 0:
        try:
            latest_ts = path.stat().st_mtime
        except OSError:
            latest_ts = time.time()

    total_tokens = input_tokens + output_tokens + cache_read + cache_write
    cost_usd = (
        round(reported_cost, 6)
        if has_reported_cost
        else _estimate_model_cost_usd(model_name, input_tokens, output_tokens, cache_read, cache_write)
    )
    return {
        "session_id": path.stem,
        "file": str(path),
        "cwd": cwd_hint,
        "model": model_name or "unknown",
        "used_codeleash": used_codeleash,
        "turns": turns,
        "input_tokens": input_tokens,
        "output_tokens": output_tokens,
        "cache_read_input_tokens": cache_read,
        "cache_creation_input_tokens": cache_write,
        "total_tokens": total_tokens,
        "tokens_per_turn": round(total_tokens / max(1, turns), 1),
        "cost_usd": cost_usd,
        "cost_source": "reported" if has_reported_cost else "estimated",
        "timestamp": latest_ts,
    }


def _aggregate_claude_group(items: list[dict[str, Any]]) -> dict[str, Any]:
    if not items:
        return {
            "sessions": 0,
            "total_turns": 0,
            "total_tokens": 0,
            "avg_tokens_per_session": 0.0,
            "avg_tokens_per_turn": 0.0,
            "total_cost_usd": 0.0,
            "avg_cost_per_session_usd": 0.0,
            "cache_read_ratio": 0.0,
        }
    tot_turns = sum(i["turns"] for i in items)
    tot_tok = sum(i["total_tokens"] for i in items)
    tot_in = sum(i["input_tokens"] + i["cache_read_input_tokens"] + i["cache_creation_input_tokens"] for i in items)
    tot_cr = sum(i["cache_read_input_tokens"] for i in items)
    tot_cost = sum(i["cost_usd"] for i in items)
    return {
        "sessions": len(items),
        "total_turns": tot_turns,
        "total_tokens": tot_tok,
        "avg_tokens_per_session": round(tot_tok / len(items), 1),
        "avg_tokens_per_turn": round(tot_tok / max(1, tot_turns), 1),
        "total_cost_usd": round(tot_cost, 4),
        "avg_cost_per_session_usd": round(tot_cost / len(items), 4),
        "cache_read_ratio": round(tot_cr / max(1, tot_in), 4),
    }


def parse_claude_code_logs(
    claude_projects_dir: Optional[Path] = None,
    *,
    window_days: int = 30,
    project_dir: Optional[str] = None,
    max_files: int = 400,
) -> dict[str, Any]:
    """Scan local Claude Code JSONL logs and compare sessions with vs without CodeLeash."""
    root = claude_projects_dir or (Path.home() / ".claude" / "projects")
    if not root.is_dir():
        return {
            "available": False,
            "source_dir": str(root),
            "sessions_scanned": 0,
            "with_codeleash": None,
            "without_codeleash": None,
            "delta": None,
        }

    cutoff = time.time() - (max(1, int(window_days)) * 86400.0)
    proj_filter = (project_dir or "").strip().lower()
    proj_name = Path(project_dir).name.lower() if proj_filter else ""

    jsonl_files = sorted(
        root.rglob("*.jsonl"),
        key=lambda p: p.stat().st_mtime if p.exists() else 0.0,
        reverse=True,
    )[:max_files]

    sessions: list[dict[str, Any]] = []
    for path in jsonl_files:
        try:
            if path.stat().st_mtime < cutoff:
                continue
        except OSError:
            continue
        parsed = _scan_claude_session_file(path)
        if not parsed or parsed["timestamp"] < cutoff:
            continue
        if proj_filter:
            hay = (parsed.get("cwd", "") + " " + str(path.parent.name)).lower()
            if proj_filter not in hay and proj_name not in hay:
                continue
        sessions.append(parsed)

    with_cl = _aggregate_claude_group([s for s in sessions if s["used_codeleash"]])
    without_cl = _aggregate_claude_group([s for s in sessions if not s["used_codeleash"]])

    delta: Optional[dict[str, Any]] = None
    if with_cl["sessions"] > 0 and without_cl["sessions"] > 0:
        base_tpt = without_cl["avg_tokens_per_turn"]
        base_tps = without_cl["avg_tokens_per_session"]
        base_cost = without_cl["avg_cost_per_session_usd"]
        delta = {
            "tokens_per_turn_delta_pct": round(((with_cl["avg_tokens_per_turn"] - base_tpt) / base_tpt) * 100.0, 2)
            if base_tpt > 0
            else 0.0,
            "tokens_per_session_delta_pct": round(((with_cl["avg_tokens_per_session"] - base_tps) / base_tps) * 100.0, 2)
            if base_tps > 0
            else 0.0,
            "cost_per_session_delta_pct": round(((with_cl["avg_cost_per_session_usd"] - base_cost) / base_cost) * 100.0, 2)
            if base_cost > 0
            else 0.0,
        }

    return {
        "available": True,
        "source_dir": str(root),
        "sessions_scanned": len(sessions),
        "with_codeleash": with_cl,
        "without_codeleash": without_cl,
        "delta": delta,
    }


def _summarize_ab_arm(runs: list[dict[str, Any]]) -> dict[str, Any]:
    if not runs:
        return {
            "tasks": 0,
            "pass_count": 0,
            "pass_rate": 0.0,
            "total_tokens": 0,
            "avg_tokens_per_task": 0.0,
            "total_cost_usd": 0.0,
            "total_turns": 0,
            "avg_duration_sec": 0.0,
        }
    tot_tok = sum(int(r.get("total_tokens") or 0) for r in runs)
    tot_cost = sum(float(r.get("cost_usd") or 0.0) for r in runs)
    tot_turns = sum(int(r.get("turns") or 0) for r in runs)
    tot_dur = sum(float(r.get("duration_sec") or 0.0) for r in runs)
    passed = sum(1 for r in runs if r.get("passed") is True)
    return {
        "tasks": len(runs),
        "pass_count": passed,
        "pass_rate": round((passed / len(runs)) * 100.0, 1),
        "total_tokens": tot_tok,
        "avg_tokens_per_task": round(tot_tok / len(runs), 1),
        "total_cost_usd": round(tot_cost, 4),
        "total_turns": tot_turns,
        "avg_duration_sec": round(tot_dur / len(runs), 2),
    }


def compare_ab_runs(
    arm_a_runs: Iterable[dict[str, Any]],
    arm_b_runs: Iterable[dict[str, Any]],
    *,
    arm_a_label: str = "Raw Client (No CodeLeash)",
    arm_b_label: str = "With CodeLeash (--profile auto)",
) -> dict[str, Any]:
    """Compare paired or unpaired A/B benchmark runs (Claude Code or Antigravity)."""
    a_list = [r for r in arm_a_runs if isinstance(r, dict)]
    b_list = [r for r in arm_b_runs if isinstance(r, dict)]
    sum_a = _summarize_ab_arm(a_list)
    sum_b = _summarize_ab_arm(b_list)
    base_tok = sum_a["total_tokens"]
    base_cost = sum_a["total_cost_usd"]
    saved_tokens = base_tok - sum_b["total_tokens"]
    saved_pct = round((saved_tokens / base_tok) * 100.0, 2) if base_tok > 0 else 0.0
    cost_saved_pct = round(((base_cost - sum_b["total_cost_usd"]) / base_cost) * 100.0, 2) if base_cost > 0 else 0.0

    b_by_id = {str(r.get("task_id") or idx): r for idx, r in enumerate(b_list)}
    per_task: list[dict[str, Any]] = []
    for idx, ra in enumerate(a_list):
        tid = str(ra.get("task_id") or idx)
        rb = b_by_id.get(tid)
        ta = int(ra.get("total_tokens") or 0)
        tb = int(rb.get("total_tokens") or 0) if rb else 0
        delta_pct = round(((ta - tb) / ta) * 100.0, 2) if (rb and ta > 0) else 0.0
        per_task.append(
            {
                "task_id": tid,
                "arm_a_tokens": ta,
                "arm_b_tokens": tb,
                "saved_tokens": (ta - tb) if rb else 0,
                "saved_pct": delta_pct,
                "arm_a_passed": bool(ra.get("passed")),
                "arm_b_passed": bool(rb.get("passed")) if rb else False,
            }
        )

    return {
        "arm_a_label": arm_a_label,
        "arm_b_label": arm_b_label,
        "arm_a": sum_a,
        "arm_b": sum_b,
        "saved_tokens": saved_tokens,
        "saved_pct": saved_pct,
        "cost_saved_usd": round(base_cost - sum_b["total_cost_usd"], 4),
        "cost_saved_pct": cost_saved_pct,
        "per_task": per_task,
    }


def _iter_audit_tool_calls(
    audit_log_path: Path,
    *,
    cutoff: float,
    proj_filter: str,
    max_audit_bytes: int,
) -> list[tuple[str, dict[str, Any]]]:
    """Read recent tool_call records from audit.jsonl matching window and project filter."""
    if not audit_log_path.is_file():
        return []
    out: list[tuple[str, dict[str, Any]]] = []
    try:
        fsize = audit_log_path.stat().st_size
        with audit_log_path.open("rb") as fh:
            if fsize > max_audit_bytes:
                fh.seek(fsize - max_audit_bytes)
                fh.readline()
            raw = fh.read().decode("utf-8", errors="replace")
        for line in raw.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(rec, dict) or rec.get("event") != "tool_call":
                continue
            ts = _parse_iso_timestamp(rec.get("ts") or rec.get("timestamp"))
            if ts > 0 and ts < cutoff:
                continue
            repo = str(rec.get("project_dir") or "(global)")
            if proj_filter and repo != proj_filter:
                continue
            out.append((repo, rec))
    except OSError:
        return []
    return out


def compute_token_savings_report(
    audit_log_path: Path,
    *,
    window_days: int = 14,
    project_dir: Optional[str] = None,
    include_claude_logs: bool = False,
    claude_projects_dir: Optional[Path] = None,
    max_audit_bytes: int = 4 * 1024 * 1024,
) -> dict[str, Any]:
    """Aggregate passive token savings from audit.jsonl (plus optional Claude Code logs)."""
    cutoff = time.time() - (max(1, int(window_days)) * 86400.0)
    proj_filter = (project_dir or "").strip()

    total_calls = 0
    metered_calls = 0
    actual_bytes_sum = 0
    baseline_bytes_sum = 0
    direct_saved_tokens = 0
    schema_saved_tokens = 0
    avoided_rework_counts: dict[str, int] = {}
    dup_warnings_total = 0
    dup_blocks_total = 0
    reusable_lookups_total = 0
    dup_by_repo: dict[str, dict[str, int]] = {}
    by_category: dict[str, dict[str, int]] = {}
    by_repo: dict[str, dict[str, int]] = {}

    for repo, rec in _iter_audit_tool_calls(
        audit_log_path, cutoff=cutoff, proj_filter=proj_filter, max_audit_bytes=max_audit_bytes
    ):
        total_calls += 1
        if "response_bytes" not in rec:
            continue
        metered_calls += 1
        rb = max(0, int(rec.get("response_bytes") or 0))
        bb = max(rb, int(rec.get("baseline_bytes") or rb))
        dst = max(0, int(rec.get("direct_saved_tokens") or 0))
        sst = max(0, int(rec.get("schema_saved_tokens") or 0))
        cat = str(rec.get("saving_category") or "other")

        actual_bytes_sum += rb
        baseline_bytes_sum += bb
        direct_saved_tokens += dst
        schema_saved_tokens += sst

        c_bucket = by_category.setdefault(cat, {"calls": 0, "actual_tokens": 0, "baseline_tokens": 0, "saved_tokens": 0})
        c_bucket["calls"] += 1
        c_bucket["actual_tokens"] += estimate_tokens(rb)
        c_bucket["baseline_tokens"] += estimate_tokens(bb)
        c_bucket["saved_tokens"] += dst

        r_bucket = by_repo.setdefault(repo, {"calls": 0, "direct_saved_tokens": 0, "schema_saved_tokens": 0})
        r_bucket["calls"] += 1
        r_bucket["direct_saved_tokens"] += dst
        r_bucket["schema_saved_tokens"] += sst

        rework_evt = rec.get("avoided_rework_event")
        if isinstance(rework_evt, str) and rework_evt:
            avoided_rework_counts[rework_evt] = avoided_rework_counts.get(rework_evt, 0) + 1

        dw = max(0, int(rec.get("duplicate_warnings") or 0))
        db = max(0, int(rec.get("duplicate_blocks") or 0))
        rl = 1 if rec.get("reusable_lookup") is True else 0
        if dw or db or rl:
            dup_warnings_total += dw
            dup_blocks_total += db
            reusable_lookups_total += rl
            d_bucket = dup_by_repo.setdefault(repo, {"duplicate_warnings": 0, "duplicate_blocks": 0, "reusable_lookups": 0})
            d_bucket["duplicate_warnings"] += dw
            d_bucket["duplicate_blocks"] += db
            d_bucket["reusable_lookups"] += rl

    actual_tokens = estimate_tokens(actual_bytes_sum)
    baseline_tokens = estimate_tokens(baseline_bytes_sum)
    direct_pct = round((direct_saved_tokens / baseline_tokens) * 100.0, 2) if baseline_tokens > 0 else 0.0
    total_rework_events = sum(avoided_rework_counts.values())

    report: dict[str, Any] = {
        "ok": True,
        "window_days": int(window_days),
        "project_dir": proj_filter or None,
        "methodology": "direct_measured uses UTF-8 bytes/4 at the MCP boundary; estimated_avoided_rework is strictly separate.",
        "direct_measured": {
            "total_tool_calls": total_calls,
            "metered_tool_calls": metered_calls,
            "actual_response_tokens": actual_tokens,
            "baseline_response_tokens": baseline_tokens,
            "direct_saved_tokens": direct_saved_tokens,
            "direct_savings_pct": direct_pct,
            "schema_saved_tokens": schema_saved_tokens,
            "total_direct_plus_schema_saved_tokens": direct_saved_tokens + schema_saved_tokens,
            "by_category": by_category,
            "by_repo": [
                {"project_dir": k, "name": Path(k).name if k != "(global)" else "(global)", **v}
                for k, v in sorted(by_repo.items(), key=lambda kv: kv[1]["direct_saved_tokens"], reverse=True)
            ],
        },
        "estimated_avoided_rework": {
            "events_count": total_rework_events,
            "by_event": avoided_rework_counts,
            "tokens_per_event_assumption": ESTIMATED_TOKENS_PER_AVOIDED_REWORK,
            "estimated_saved_tokens": total_rework_events * ESTIMATED_TOKENS_PER_AVOIDED_REWORK,
        },
        "duplicate_code_prevention": {
            "duplicate_warnings": dup_warnings_total,
            "duplicate_blocks": dup_blocks_total,
            "total_duplicates_caught": dup_warnings_total + dup_blocks_total,
            "reusable_lookups": reusable_lookups_total,
            "by_repo": [
                {
                    "project_dir": k,
                    "name": Path(k).name if k != "(global)" else "(global)",
                    "total_duplicates_caught": v["duplicate_warnings"] + v["duplicate_blocks"],
                    **v,
                }
                for k, v in sorted(
                    dup_by_repo.items(),
                    key=lambda kv: kv[1]["duplicate_warnings"] + kv[1]["duplicate_blocks"],
                    reverse=True,
                )
            ],
        },
    }

    if include_claude_logs:
        report["claude_code_comparison"] = parse_claude_code_logs(
            claude_projects_dir=claude_projects_dir,
            window_days=window_days,
            project_dir=proj_filter or None,
        )

    return report


def render_token_report_markdown(report: dict[str, Any]) -> str:
    """Render a clean Markdown report suitable for CLI output, README, or PRs."""
    dm = report.get("direct_measured") or {}
    rw = report.get("estimated_avoided_rework") or {}
    lines = [
        f"## CodeLeash Token Savings Report ({report.get('window_days', 14)}d)",
        "",
        "### 1. Direct Measured Savings (UTF-8 bytes / 4 at MCP boundary)",
        f"- **Metered Tool Calls:** {dm.get('metered_tool_calls', 0)} / {dm.get('total_tool_calls', 0)}",
        f"- **Payload Tokens Saved:** {dm.get('direct_saved_tokens', 0):,} tokens ({dm.get('direct_savings_pct', 0.0)}% reduction vs full-file/raw baseline)",
        f"- **Schema Profile Savings (`--profile auto`):** {dm.get('schema_saved_tokens', 0):,} tokens",
        f"- **Combined Direct + Schema Saved:** {dm.get('total_direct_plus_schema_saved_tokens', 0):,} tokens",
        "",
    ]
    cats = dm.get("by_category") or {}
    if cats:
        lines.extend(
            [
                "| Category | Calls | Baseline Tokens | Actual Tokens | Saved Tokens |",
                "| :--- | ---: | ---: | ---: | ---: |",
            ]
        )
        for cat, vals in sorted(cats.items(), key=lambda kv: kv[1].get("saved_tokens", 0), reverse=True):
            lines.append(
                f"| `{cat}` | {vals.get('calls', 0)} | {vals.get('baseline_tokens', 0):,} | "
                f"{vals.get('actual_tokens', 0):,} | {vals.get('saved_tokens', 0):,} |"
            )
        lines.append("")

    dup = report.get("duplicate_code_prevention") or {}
    lines.extend(
        [
            "### 2. Estimated Avoided Rework (Strictly Separate)",
            f"- **Prevented Rework Events:** {rw.get('events_count', 0)} "
            f"(~{rw.get('estimated_saved_tokens', 0):,} est. tokens @ {rw.get('tokens_per_event_assumption', 2500):,}/event)",
            "",
            "### 3. Duplicate Code Prevention",
            f"- **Duplicates Caught:** {dup.get('total_duplicates_caught', 0)} "
            f"({dup.get('duplicate_warnings', 0)} warnings, {dup.get('duplicate_blocks', 0)} blocks/rollbacks)",
            f"- **Proactive Reuse Lookups (`find_reusable`):** {dup.get('reusable_lookups', 0)}",
        ]
    )

    cc = report.get("claude_code_comparison")
    if isinstance(cc, dict):
        lines.append("")
        lines.append("### 3. Real Claude Code Session Logs (`~/.claude/projects`)")
        if not cc.get("available"):
            lines.append(f"- No Claude Code log directory found at `{cc.get('source_dir')}`.")
        else:
            w = cc.get("with_codeleash") or {}
            wo = cc.get("without_codeleash") or {}
            lines.extend(
                [
                    f"- **Sessions Scanned:** {cc.get('sessions_scanned', 0)}",
                    "| Group | Sessions | Avg Tokens / Turn | Avg Tokens / Session | Avg Cost / Session | Cache Hit |",
                    "| :--- | ---: | ---: | ---: | ---: | ---: |",
                    f"| With CodeLeash | {w.get('sessions', 0)} | {w.get('avg_tokens_per_turn', 0):,.1f} | "
                    f"{w.get('avg_tokens_per_session', 0):,.1f} | ${w.get('avg_cost_per_session_usd', 0):.4f} | {w.get('cache_read_ratio', 0) * 100:.1f}% |",
                    f"| Without CodeLeash | {wo.get('sessions', 0)} | {wo.get('avg_tokens_per_turn', 0):,.1f} | "
                    f"{wo.get('avg_tokens_per_session', 0):,.1f} | ${wo.get('avg_cost_per_session_usd', 0):.4f} | {wo.get('cache_read_ratio', 0) * 100:.1f}% |",
                ]
            )
            delta = cc.get("delta")
            if isinstance(delta, dict):
                lines.append(
                    f"- **Delta (With vs Without):** Tokens/Turn `{delta.get('tokens_per_turn_delta_pct', 0):+.2f}%`, "
                    f"Tokens/Session `{delta.get('tokens_per_session_delta_pct', 0):+.2f}%`, "
                    f"Cost/Session `{delta.get('cost_per_session_delta_pct', 0):+.2f}%`"
                )
    return "\n".join(lines)


def run_cli_token_compare(arm_a_path: Path, arm_b_path: Path) -> int:
    """CLI helper for `--token-compare ARM_A_JSON ARM_B_JSON`."""
    import sys

    try:
        raw_a = json.loads(arm_a_path.read_text(encoding="utf-8"))
        raw_b = json.loads(arm_b_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"Error reading A/B files: {exc}", file=sys.stderr)
        return 2
    runs_a = raw_a.get("runs", raw_a) if isinstance(raw_a, dict) else raw_a
    runs_b = raw_b.get("runs", raw_b) if isinstance(raw_b, dict) else raw_b
    cmp_res = compare_ab_runs(
        runs_a if isinstance(runs_a, list) else [],
        runs_b if isinstance(runs_b, list) else [],
        arm_a_label=str(raw_a.get("label", arm_a_path.stem)) if isinstance(raw_a, dict) else arm_a_path.stem,
        arm_b_label=str(raw_b.get("label", arm_b_path.stem)) if isinstance(raw_b, dict) else arm_b_path.stem,
    )
    print(json.dumps(cmp_res, indent=2, ensure_ascii=False))
    return 0


def run_cli_token_report(
    audit_log_path: Path,
    *,
    days: int = 14,
    with_claude_logs: bool = False,
    output_json: bool = False,
) -> int:
    """CLI helper for `--token-report`."""
    tok_report = compute_token_savings_report(
        audit_log_path,
        window_days=max(1, min(int(days), 90)),
        include_claude_logs=bool(with_claude_logs),
    )
    if output_json:
        print(json.dumps(tok_report, indent=2, ensure_ascii=False))
    else:
        print(render_token_report_markdown(tok_report))
    return 0
