"""C# / .NET StackPack: .sln/.csproj detection, dotnet allowlists, MSBuild/xUnit/NUnit failure parser, and Clean Architecture policy preset."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from . import StackPack

# MSBuild / Roslyn C# compiler error:
# "src/Program.cs(42,15): error CS0103: The name 'foo' does not exist [/path/App.csproj]"
_MSBUILD_ERR_RE = re.compile(
    r"^([^\s(]+\.cs)\((\d+),(\d+)\):\s+error\s+([A-Z]+\d+):\s+(.+?)(?:\s+\[[^\]]+\])?$"
)
# dotnet test (xUnit / NUnit / MSTest) failure header:
# "  Failed MyApp.Tests.OrderTests.ShouldRejectNegative [12 ms]"
_DOTNET_TEST_FAIL_RE = re.compile(
    r"^\s*Failed\s+([A-Za-z_][\w.<>]+(?:\([^)]*\))?)\s*(?:\[[^\]]+\])?$"
)
# .NET stack trace line:
# "     at MyApp.Tests.OrderTests.ShouldRejectNegative() in /path/tests/OrderTests.cs:line 42"
_DOTNET_STACK_RE = re.compile(
    r"^\s*at\s+.+?\s+in\s+(.+?\.cs):line\s+(\d+)$"
)


def detect_dotnet_stack(root: Path, entries: list[str]) -> dict[str, Any] | None:
    slns = [e for e in entries if e.endswith(".sln") and (root / e).is_file()]
    csprojs = [e for e in entries if e.endswith(".csproj") and (root / e).is_file()]
    has_props = (root / "Directory.Build.props").is_file()
    has_global = (root / "global.json").is_file()

    # Also check immediate src/ or tests/ child dirs for .csproj when a .sln or Directory.Build.props exists
    nested_csprojs: list[str] = []
    if slns or has_props or has_global:
        for parent_name in ("src", "tests", "test", "services", "apps"):
            pdir = root / parent_name
            if not pdir.is_dir():
                continue
            try:
                for child in sorted(pdir.iterdir()):
                    if child.is_dir():
                        for f in sorted(child.iterdir()):
                            if f.suffix == ".csproj" and f.is_file():
                                nested_csprojs.append(f"{parent_name}/{child.name}/{f.name}")
                    elif child.suffix == ".csproj" and child.is_file():
                        nested_csprojs.append(f"{parent_name}/{child.name}")
            except OSError:
                continue

    if not slns and not csprojs and not has_props and not nested_csprojs:
        return None

    return {
        "solutions": slns,
        "projects": [*csprojs, *nested_csprojs][:24],
        "has_global_json": has_global,
        "has_directory_build_props": has_props,
    }


def parse_dotnet_failures(lines: list[str]) -> list[dict[str, Any]]:
    """Parse MSBuild/Roslyn CSxxxx compiler errors and dotnet test (xUnit/NUnit/MSTest) failures."""
    out: list[dict[str, Any]] = []
    n = len(lines)
    for i, raw in enumerate(lines):
        stripped = raw.strip()
        if not stripped:
            continue

        m = _MSBUILD_ERR_RE.match(stripped)
        if m:
            out.append({
                "runner": "msbuild",
                "file": m.group(1),
                "line": int(m.group(2)),
                "code": m.group(4),
                "message": m.group(5).strip(),
            })
            continue

        m = _DOTNET_TEST_FAIL_RE.match(raw)
        if m:
            test_name = m.group(1).strip()
            found_file: str | None = None
            found_line: int | None = None
            err_msg = "dotnet test failed"
            capture_msg = False
            for j in range(i + 1, min(n, i + 20)):
                sub_raw = lines[j]
                sub = sub_raw.strip()
                if _DOTNET_TEST_FAIL_RE.match(sub_raw):
                    break
                if sub.startswith("Error Message:"):
                    capture_msg = True
                    inline = sub[len("Error Message:"):].strip()
                    if inline:
                        err_msg = inline
                        capture_msg = False
                    continue
                if capture_msg and sub and not sub.startswith("Stack Trace:"):
                    err_msg = sub
                    capture_msg = False
                    continue
                ms = _DOTNET_STACK_RE.match(sub_raw)
                if ms:
                    found_file = ms.group(1).strip()
                    found_line = int(ms.group(2))
                    break
            item: dict[str, Any] = {
                "runner": "dotnet_test",
                "test_name": test_name,
                "message": err_msg,
            }
            if found_file:
                item["file"] = found_file
            if found_line is not None:
                item["line"] = found_line
            out.append(item)
    return out


def dotnet_clean_arch_starter_policy() -> dict[str, Any]:
    return {
        "version": "1.0",
        "preset": "dotnet-clean-arch",
        "check_syntax": True,
        "reusable_paths": [
            "src/Common",
            "src/Shared",
            "src/Core",
            "src/BuildingBlocks",
            "Common",
            "Shared",
        ],
        "banned_calls": [
            {
                "id": "dotnet-no-console-writeline",
                "pattern": "Console.WriteLine",
                "severity": "warn",
                "file_globs": ["src/**/*.cs"],
                "message": "Avoid Console.WriteLine in production .NET services.",
                "replacement": "Inject ILogger<T> and use structured logging.",
            },
            {
                "id": "dotnet-no-sync-over-async",
                "pattern": ".Result",
                "severity": "warn",
                "file_globs": ["src/**/*.cs"],
                "message": "Avoid blocking .Result on Tasks (deadlock & thread-pool starvation risk).",
                "replacement": "Use async/await end-to-end.",
            },
        ],
        "banned_imports": [],
        "architecture_boundaries": [
            {
                "id": "dotnet-controllers-no-efcore",
                "from_glob": "**/Controllers/**/*.cs",
                "forbid_import": "Microsoft.EntityFrameworkCore",
                "severity": "error",
                "message": "API Controllers must not import EntityFrameworkCore directly.",
                "replacement": "Delegate data access through Application services or MediatR handlers.",
            }
        ],
        "scoped_rules": [
            {
                "glob": "**/Controllers/**/*.cs",
                "rules": [
                    "Keep ASP.NET controllers thin; return typed ActionResult/IResult and delegate logic to Application layer.",
                ],
            },
            {
                "glob": "src/**/*.cs",
                "rules": [
                    "Propagate CancellationToken through async service and repository methods.",
                ],
            },
        ],
        "duplicate_check": {
            "enabled": True,
            "min_lines": 8,
            "similarity_threshold": 0.78,
            "min_ratio_floor": 0.12,
            "filter_boilerplate": True,
            "severity": "warn",
        },
        "size_limits": {
            "enabled": True,
            "max_file_lines": {"warn": 400, "error": 650},
            "max_function_lines": {"warn": 80, "error": 150},
            "exclude_globs": ["**/obj/**", "**/bin/**", "**/*.g.cs", "**/*.Designer.cs", "**/*Tests.cs"],
        },
    }


_DOTNET_SAFE_SUBS = ["build", "test", "format", "restore", "clean", "list", "--info", "--version"]

DOTNET_PACK = StackPack(
    name="dotnet",
    extensions=(".cs",),
    manifest_patterns=("*.sln", "*.csproj", "Directory.Build.props", "global.json"),
    ignored_dirs=("bin", "obj", ".vs", "TestResults"),
    verifiers={
        "dotnet": _DOTNET_SAFE_SUBS,
    },
    job_binaries={
        "dotnet": _DOTNET_SAFE_SUBS,
    },
    repo_check_binaries={
        "dotnet": ["format", "build"],
    },
    service_binaries=("dotnet",),
    failure_parser=parse_dotnet_failures,
    policy_preset="dotnet-clean-arch",
    starter_policy=dotnet_clean_arch_starter_policy,
    detector=detect_dotnet_stack,
)
