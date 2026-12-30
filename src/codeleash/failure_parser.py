"""Zero-dependency structured test & lint failure parser (pytest, unittest, ruff, mypy, jest/vitest, playwright, tsc, xcodebuild, go, cargo, java/junit, dotnet/msbuild)."""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any

from .config import redact_secrets
from .stacks import run_stack_failure_parsers

# ANSI escape sequence stripper
_ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
# Docker BuildKit step prefix: "#39 206.5 FAILED tests/..." or "#12 [builder 3/5] 0.42 ..."
# Matches at most one trailing space so inner indentation (go test, unittest, cargo) is preserved.
_BUILDKIT_PREFIX_RE = re.compile(r"^#\d+\s+(?:\[[^\]]+\]\s+)?\d+(?:\.\d+)?(?: |$)")

# pytest: "FAILED tests/test_foo.py::TestA::test_bar - AssertionError: boom"
_PYTEST_FAILED_RE = re.compile(r"^FAILED\s+([^\s:]+)(?:::([^\s]+))?(?:\s+-\s+(.+))?$")
# pytest short traceback line: "tests/test_foo.py:42: AssertionError" or "src/app.py:10: ValueError: bad"
# Intentionally excludes *Warning (UserWarning, DeprecationWarning, etc.) so warnings are never misclassified as failures.
_PYTEST_LOC_RE = re.compile(r"^([A-Za-z0-9_./-]+\.py):(\d+):\s+([A-Za-z_]\w*(?:Error|Exception|Failure).*)$")
_PYTEST_WARNINGS_START_RE = re.compile(r"^=+\s*warnings\s+summary\s*=+$", re.IGNORECASE)
_PYTEST_SECTION_HEADER_RE = re.compile(r"^=+\s*.+?\s*=+$")
_VENDOR_PATH_SEGMENTS = ("/.venv/", "/venv/", "/site-packages/", "/dist-packages/", "/node_modules/")

# unittest: "FAIL: test_bar (tests.test_foo.TestA)" or "ERROR: ..."
_UNITTEST_HEADER_RE = re.compile(r"^(?:FAIL|ERROR):\s+([^\s(]+)\s+\(([^)]+)\)")
_PY_TRACE_FILE_RE = re.compile(r'^\s*File "([^"]+)", line (\d+), in (\S+)')

# ruff: "src/app.py:12:5: F401 `os` imported but unused"
_RUFF_RE = re.compile(r"^([A-Za-z0-9_./-]+\.py):(\d+):(\d+):\s+([A-Z]{1,4}\d{3,4})\s+(.+)$")

# mypy: "src/app.py:12: error: Incompatible types ...  [assignment]"
_MYPY_RE = re.compile(r"^([A-Za-z0-9_./-]+\.py):(\d+)(?::\d+)?:\s+error:\s+(.+?)(?:\s+\[([^\]]+)\])?$")

# TypeScript tsc: "src/foo.ts(12,5): error TS2345: Argument of type ..."
_TSC_RE = re.compile(r"^([A-Za-z0-9_./-]+\.[cm]?[jt]sx?)\((\d+),(\d+)\):\s+error\s+(TS\d+):\s+(.+)$")

# vitest / jest: "FAIL src/foo.test.ts" / "● Suite › test name" / "× test name"
_JS_FAIL_FILE_RE = re.compile(r"^\s*(?:FAIL|❯)\s+([A-Za-z0-9_./-]+\.(?:[cm]?[jt]sx?))")
_JS_FAIL_CASE_RE = re.compile(r"^\s*(?:●|×|✕)\s+(.+)$")
_JS_STACK_LOC_RE = re.compile(r"\(?([A-Za-z0-9_./-]+\.[cm]?[jt]sx?):(\d+):\d+\)?")

# Playwright E2E:
# "  1) [chromium] › e2e/extension.spec.ts:373:1 › Suite › test name ─────"
# or "  1) e2e/extension.spec.ts:373:1 › test name"
_PW_FAIL_HEADER_RE = re.compile(
    r"^\s*\d+\)\s+(?:\[[^\]]+\]\s+›\s+)?([^\s:]+\.(?:[cm]?[jt]sx?)):(\d+):\d+\s+›\s+(.+?)(?:\s+─+)?$"
)
_PW_ERR_MSG_RE = re.compile(r"^(?:Error:|TimeoutError:|AssertionError:|Test timeout of \d+ms exceeded\.)\s*(.*)$")

# Xcode / Swift compiler error & XCTest
_SWIFT_ERR_RE = re.compile(r"^([^\s:]+\.(?:swift|m|mm|h|c|cpp)):(\d+):(\d+):\s+error:\s+(.+)$")
_XCTEST_FAIL_RE = re.compile(r"Test Case '([^']+)' failed")

# Go test: "--- FAIL: TestFoo (0.01s)" and "    foo_test.go:25: expected 1, got 2"
_GO_FAIL_RE = re.compile(r"^---\s+FAIL:\s+(\S+)")
_GO_LOC_RE = re.compile(r"^\s+([A-Za-z0-9_./-]+\.go):(\d+):\s+(.+)$")

# Rust / Cargo: "error[E0308]: mismatched types" followed by " --> src/main.rs:12:5"
_RUST_ERR_RE = re.compile(r"^error(?:\[([A-Z]\d+)\])?:\s+(.+)$")
_RUST_LOC_RE = re.compile(r"^\s*-->\s+([^:\s]+):(\d+):(\d+)")


def parse_test_failures(raw_text: str, *, max_items: int = 30) -> dict[str, Any]:
    """Extract compact, structured failure records from raw test/lint/build output."""
    if not raw_text:
        return {"total_failures": 0, "detected_runners": [], "truncated": False, "failures": []}

    cleaned = _ANSI_RE.sub("", redact_secrets(raw_text))
    lines = [_BUILDKIT_PREFIX_RE.sub("", ln) for ln in cleaned.splitlines()]
    failures: list[dict[str, Any]] = []
    seen_keys: set[tuple[str, str, int | None, str]] = set()
    runners: set[str] = set()

    def _add(
        *,
        runner: str,
        file: str | None = None,
        line: int | None = None,
        test_name: str | None = None,
        code: str | None = None,
        message: str = "",
    ) -> None:
        runners.add(runner)
        short_msg = " ".join(message.strip().split())[:220]
        key = (runner, file or "", line, test_name or short_msg[:80])
        if key in seen_keys:
            return
        seen_keys.add(key)
        item: dict[str, Any] = {"runner": runner}
        if file:
            item["file"] = file
        if line is not None:
            item["line"] = line
        if test_name:
            item["test_name"] = test_name
        if code:
            item["code"] = code
        if short_msg:
            item["message"] = short_msg
        failures.append(item)

    current_js_file: str | None = None
    current_go_test: str | None = None
    in_pytest_warnings = False
    i = 0
    n = len(lines)

    while i < n:
        ln = lines[i]
        stripped = ln.strip()

        if _PYTEST_WARNINGS_START_RE.match(stripped):
            in_pytest_warnings = True
            i += 1
            continue
        if in_pytest_warnings:
            if _PYTEST_SECTION_HEADER_RE.match(stripped):
                in_pytest_warnings = False
            else:
                i += 1
                continue

        # 1. ruff
        m = _RUFF_RE.match(stripped)
        if m:
            _add(runner="ruff", file=m.group(1), line=int(m.group(2)), code=m.group(4), message=m.group(5))
            i += 1
            continue

        # 2. mypy
        m = _MYPY_RE.match(stripped)
        if m:
            _add(runner="mypy", file=m.group(1), line=int(m.group(2)), code=m.group(4), message=m.group(3))
            i += 1
            continue

        # 3. tsc
        m = _TSC_RE.match(stripped)
        if m:
            _add(runner="tsc", file=m.group(1), line=int(m.group(2)), code=m.group(4), message=m.group(5))
            i += 1
            continue

        # 4. pytest summary line
        m = _PYTEST_FAILED_RE.match(stripped)
        if m:
            _add(runner="pytest", file=m.group(1), test_name=m.group(2), message=m.group(3) or "Test failed")
            i += 1
            continue

        # 5. pytest location line
        m = _PYTEST_LOC_RE.match(stripped)
        if m:
            _add(runner="pytest", file=m.group(1), line=int(m.group(2)), message=m.group(3))
            i += 1
            continue

        # 6. unittest FAIL / ERROR block
        m = _UNITTEST_HEADER_RE.match(stripped)
        if m:
            tname = f"{m.group(2)}.{m.group(1)}"
            last_file: str | None = None
            last_line: int | None = None
            err_msg = ""
            j = i + 1
            while j < min(n, i + 30):
                sub = lines[j]
                if sub.startswith(("====", "----")) and j > i + 2:
                    break
                mf = _PY_TRACE_FILE_RE.match(sub)
                if mf:
                    last_file = mf.group(1)
                    last_line = int(mf.group(2))
                elif sub.strip() and not sub.startswith("  ") and ":" in sub and not sub.startswith("Traceback"):
                    err_msg = sub.strip()
                j += 1
            _add(runner="unittest", file=last_file, line=last_line, test_name=tname, message=err_msg or "Test failed")
            i += 1
            continue

        # 7. Swift / Xcode compiler error & XCTest
        m = _SWIFT_ERR_RE.match(stripped)
        if m:
            _add(runner="xcodebuild", file=m.group(1), line=int(m.group(2)), message=m.group(4))
            i += 1
            continue
        m = _XCTEST_FAIL_RE.search(stripped)
        if m:
            _add(runner="xctest", test_name=m.group(1), message="Test case failed")
            i += 1
            continue

        # 8a. Playwright E2E failure block
        m = _PW_FAIL_HEADER_RE.match(ln)
        if m:
            pw_file = m.group(1)
            pw_line = int(m.group(2))
            pw_test = m.group(3).strip().rstrip("─").strip()
            pw_msg = ""
            for j in range(i + 1, min(n, i + 18)):
                sub = lines[j].strip()
                if _PW_FAIL_HEADER_RE.match(lines[j]):
                    break
                if not pw_msg:
                    me = _PW_ERR_MSG_RE.match(sub)
                    if me:
                        pw_msg = sub
                mloc = _JS_STACK_LOC_RE.search(sub)
                if (
                    mloc
                    and "node_modules" not in mloc.group(1)
                    and (mloc.group(1) == pw_file or mloc.group(1).endswith("/" + pw_file))
                ):
                    pw_line = int(mloc.group(2))
            _add(
                runner="playwright",
                file=pw_file,
                line=pw_line,
                test_name=pw_test,
                message=pw_msg or "Playwright test failed",
            )
            i += 1
            continue

        # 8b. vitest / jest
        m = _JS_FAIL_FILE_RE.match(ln)
        if m:
            current_js_file = m.group(1)
            i += 1
            continue
        m = _JS_FAIL_CASE_RE.match(ln)
        if m:
            case_name = m.group(1).strip()
            found_file = current_js_file
            found_line: int | None = None
            err_line = ""
            for j in range(i + 1, min(n, i + 12)):
                sub = lines[j].strip()
                if not err_line and any(k in sub for k in ("Error:", "Expected", "AssertionError", "Received")):
                    err_line = sub
                mloc = _JS_STACK_LOC_RE.search(sub)
                if mloc and "node_modules" not in mloc.group(1):
                    found_file = mloc.group(1)
                    found_line = int(mloc.group(2))
                    break
            _add(runner="jest/vitest", file=found_file, line=found_line, test_name=case_name, message=err_line or "Test failed")
            i += 1
            continue

        # 9. Go test
        m = _GO_FAIL_RE.match(stripped)
        if m:
            current_go_test = m.group(1)
            _add(runner="go_test", test_name=current_go_test, message="Go test failed")
            i += 1
            continue
        m = _GO_LOC_RE.match(ln)
        if m and current_go_test:
            _add(runner="go_test", file=m.group(1), line=int(m.group(2)), test_name=current_go_test, message=m.group(3))
            i += 1
            continue

        # 10. Rust / Cargo
        m = _RUST_ERR_RE.match(stripped)
        if m and i + 1 < n:
            mloc = _RUST_LOC_RE.match(lines[i + 1])
            if mloc:
                _add(
                    runner="cargo",
                    file=mloc.group(1),
                    line=int(mloc.group(2)),
                    code=m.group(1),
                    message=m.group(2),
                )
                i += 2
                continue

        i += 1

    # 11. Pluggable StackPack failure parsers (Java/Maven/Gradle/JUnit, C#/MSBuild/dotnet test, custom packs)
    for item in run_stack_failure_parsers(lines):
        _add(
            runner=str(item.get("runner") or "stack"),
            file=item.get("file"),
            line=item.get("line"),
            test_name=item.get("test_name"),
            code=item.get("code"),
            message=str(item.get("message") or ""),
        )

    total = len(failures)
    return {
        "total_failures": total,
        "detected_runners": sorted(runners),
        "truncated": total > max_items,
        "failures": failures[:max_items],
    }


def _is_vendor_path(file_path: str) -> bool:
    norm = "/" + file_path.replace("\\", "/").lstrip("/")
    return any(seg in norm for seg in _VENDOR_PATH_SEGMENTS)


def select_primary_failure_target(
    failures: list[dict[str, Any]],
    *,
    cwd: str,
    project_dir: str | None = None,
) -> tuple[str, int] | None:
    """Pick the best project-local (file_path, line) target for next_action read_file.

    Skips vendor/venv frames (.venv, site-packages, node_modules) and normalizes
    relative paths emitted from subdir pipelines (e.g. '../../packages/...') cleanly
    relative to project_dir so RootGuard never rejects next_action.
    """
    if not failures or not cwd:
        return None
    base_dir = os.path.realpath(project_dir or cwd)
    exec_cwd = os.path.realpath(cwd)

    ordered = [f for f in failures if f.get("file") and not _is_vendor_path(str(f["file"]))]
    if not ordered:
        ordered = [f for f in failures if f.get("file")]

    for item in ordered:
        raw_file = str(item.get("file") or "").strip()
        if not raw_file:
            continue
        ln = max(1, int(item.get("line") or 1))
        if os.path.isabs(raw_file):
            resolved = os.path.realpath(raw_file)
        else:
            cand = os.path.realpath(os.path.join(exec_cwd, raw_file))
            if os.path.exists(cand):
                resolved = cand
            else:
                resolved = os.path.realpath(os.path.join(base_dir, raw_file))
        if resolved == base_dir or resolved.startswith(base_dir + os.sep):
            rel = os.path.relpath(resolved, base_dir).replace("\\", "/")
            if not rel.startswith(".."):
                return rel, ln
        if not os.path.isabs(raw_file) and not raw_file.startswith(".."):
            return raw_file, ln
    return None
