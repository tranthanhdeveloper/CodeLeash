"""Deterministic Code Compliance & Policy Engine (.mcp-policy.json) with hierarchical monorepo merging."""

from __future__ import annotations

import ast
import fnmatch
from functools import lru_cache
import json
import os
import re
from pathlib import Path
from typing import Any

from .indexer import (
    CodeIndexer,
    DEFAULT_REUSABLE_PATHS,
    ImportRecord,
    detect_language,
    extract_file_intel_detailed,
)
from .lexer import strip_comments_and_strings
from .stacks import stack_policy_presets

POLICY_FILENAME = ".mcp-policy.json"
AVAILABLE_PRESETS = ("auto", "ios-mvvm", "microservices", "frontend", "python-backend", *tuple(stack_policy_presets().keys()))


def default_policy() -> dict[str, Any]:
    return {
        "version": "1.0",
        "preset": "generic",
        "source": "built-in-default",
        "check_syntax": True,
        "reusable_paths": list(DEFAULT_REUSABLE_PATHS),
        "banned_calls": [
            {
                "id": "no-eval",
                "pattern": "eval",
                "is_regex": False,
                "severity": "error",
                "file_globs": ["*.py", "*.js", "*.ts", "*.tsx", "*.jsx", "*.vue", "*.svelte"],
                "message": "Avoid eval() for security and maintainability.",
                "replacement": "Use explicit parsers (json.loads / ast.literal_eval) or a safe dispatch map.",
            }
        ],
        "banned_imports": [],
        "architecture_boundaries": [],
        "scoped_rules": [],
        "duplicate_check": {
            "enabled": True,
            "min_lines": 6,
            "similarity_threshold": 0.75,
            "min_ratio_floor": 0.10,
            "filter_boilerplate": True,
            "severity": "warn",
            "allow_skip_in_gate": False,
        },
        "size_limits": {
            "enabled": False,
            "max_file_lines": {"warn": 350, "error": 550},
            "max_function_lines": {"warn": 80, "error": 150},
            "exclude_globs": ["**/Generated/**", "**/*.generated.*", "**/fixtures/**", "**/__mocks__/**"],
        },
        "repo_checks": [],
        "repo_rules_args": [],
        "pipelines": {},
        "required_pipelines": [],
        "default_pipeline": "",
        "post_edit_hooks": [],
        "max_verify_retries": 2,
        "min_rule_precision": 0.95,
        "allowed_python_modules": [],
        "sandbox": {
            "enabled": False,
            "allow_network": False,
            "extra_write_paths": [],
        },
        "operational_guards": {
            "blocked_commands": [],
            "protected_paths": [],
            "required_preconditions": [],
        },
        "product_ops_governance": {
            "enabled": False,
            "require_rubric_on_branches": [],
            "require_rubric_on_paths": [],
            "require_spec_product_fields": False,
            "require_visual_verification_on_paths": [],
        },
    }


def _merge_rules_by_id(parent: list[dict[str, Any]], child: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Merge rule arrays so child rules extend parent rules and override matching 'id' entries."""
    by_id: dict[str, dict[str, Any]] = {}
    ordered_keys: list[str] = []
    anonymous: list[dict[str, Any]] = []
    for item in (*parent, *child):
        if not isinstance(item, dict):
            continue
        rid = item.get("id")
        if rid:
            key = str(rid)
            if key not in by_id:
                ordered_keys.append(key)
            by_id[key] = item
        else:
            anonymous.append(item)
    return [by_id[k] for k in ordered_keys] + anonymous


def _merge_policies(parent: dict[str, Any], child: dict[str, Any], child_source: str) -> dict[str, Any]:
    """Deterministically merge a nested child .mcp-policy.json on top of its parent policy."""
    merged = dict(parent)
    sources = list(parent.get("sources") or ([parent["source"]] if parent.get("source") else []))
    sources.append(child_source)
    merged["source"] = child_source
    merged["sources"] = sources

    if "version" in child:
        merged["version"] = child["version"]
    if "preset" in child:
        merged["preset"] = child["preset"]
    if "check_syntax" in child:
        merged["check_syntax"] = bool(child["check_syntax"])
    if "reusable_paths" in child and isinstance(child["reusable_paths"], list):
        merged["reusable_paths"] = list(dict.fromkeys([*(parent.get("reusable_paths") or []), *child["reusable_paths"]]))
    if "banned_calls" in child and isinstance(child["banned_calls"], list):
        merged["banned_calls"] = _merge_rules_by_id(parent.get("banned_calls") or [], child["banned_calls"])
    if "banned_imports" in child and isinstance(child["banned_imports"], list):
        merged["banned_imports"] = _merge_rules_by_id(parent.get("banned_imports") or [], child["banned_imports"])
    if "architecture_boundaries" in child and isinstance(child["architecture_boundaries"], list):
        merged["architecture_boundaries"] = _merge_rules_by_id(
            parent.get("architecture_boundaries") or [],
            child["architecture_boundaries"],
        )
    if "scoped_rules" in child and isinstance(child["scoped_rules"], list):
        merged["scoped_rules"] = [*(parent.get("scoped_rules") or []), *child["scoped_rules"]]
    if "duplicate_check" in child and isinstance(child["duplicate_check"], dict):
        merged["duplicate_check"] = {**(parent.get("duplicate_check") or {}), **child["duplicate_check"]}
    if "size_limits" in child and isinstance(child["size_limits"], dict):
        merged["size_limits"] = {**(parent.get("size_limits") or {}), **child["size_limits"]}
    if "repo_checks" in child and isinstance(child["repo_checks"], list):
        merged["repo_checks"] = _merge_rules_by_id(parent.get("repo_checks") or [], child["repo_checks"])
    if "repo_rules_args" in child and isinstance(child["repo_rules_args"], list):
        merged["repo_rules_args"] = [str(a) for a in child["repo_rules_args"] if isinstance(a, str) and a.strip()]
    if "pipelines" in child and isinstance(child["pipelines"], dict):
        merged["pipelines"] = {**(parent.get("pipelines") or {}), **child["pipelines"]}
    if "required_pipelines" in child and isinstance(child["required_pipelines"], list):
        merged["required_pipelines"] = _merge_rules_by_id(
            parent.get("required_pipelines") or [],
            child["required_pipelines"],
        )
    if "default_pipeline" in child and isinstance(child["default_pipeline"], str):
        merged["default_pipeline"] = child["default_pipeline"].strip()
    if "post_edit_hooks" in child and isinstance(child["post_edit_hooks"], list):
        merged["post_edit_hooks"] = _merge_rules_by_id(
            parent.get("post_edit_hooks") or [],
            child["post_edit_hooks"],
        )
    if "max_verify_retries" in child and isinstance(child["max_verify_retries"], int) and not isinstance(child["max_verify_retries"], bool):
        merged["max_verify_retries"] = max(1, int(child["max_verify_retries"]))
    if "min_rule_precision" in child and isinstance(child["min_rule_precision"], (int, float)) and not isinstance(child["min_rule_precision"], bool):
        merged["min_rule_precision"] = max(0.5, min(1.0, float(child["min_rule_precision"])))
    if "allowed_python_modules" in child and isinstance(child["allowed_python_modules"], list):
        merged["allowed_python_modules"] = list(
            dict.fromkeys([*(parent.get("allowed_python_modules") or []), *child["allowed_python_modules"]])
        )
    if "sandbox" in child and isinstance(child["sandbox"], dict):
        merged["sandbox"] = {**(parent.get("sandbox") or {}), **child["sandbox"]}
    if "operational_guards" in child and isinstance(child["operational_guards"], dict):
        parent_og = parent.get("operational_guards") or {}
        child_og = child["operational_guards"]
        merged["operational_guards"] = {
            "blocked_commands": _merge_rules_by_id(
                parent_og.get("blocked_commands") or [],
                child_og.get("blocked_commands") or [],
            ),
            "protected_paths": _merge_rules_by_id(
                parent_og.get("protected_paths") or [],
                child_og.get("protected_paths") or [],
            ),
            "required_preconditions": _merge_rules_by_id(
                parent_og.get("required_preconditions") or [],
                child_og.get("required_preconditions") or [],
            ),
        }
    if "product_ops_governance" in child and isinstance(child["product_ops_governance"], dict):
        parent_pog = parent.get("product_ops_governance") or {}
        child_pog = child["product_ops_governance"]
        merged["product_ops_governance"] = {
            "enabled": bool(child_pog.get("enabled", parent_pog.get("enabled", False))),
            "require_rubric_on_branches": list(
                dict.fromkeys(
                    [
                        *(parent_pog.get("require_rubric_on_branches") or []),
                        *(child_pog.get("require_rubric_on_branches") or []),
                    ]
                )
            ),
            "require_rubric_on_paths": list(
                dict.fromkeys(
                    [
                        *(parent_pog.get("require_rubric_on_paths") or []),
                        *(child_pog.get("require_rubric_on_paths") or []),
                    ]
                )
            ),
            "require_spec_product_fields": bool(
                child_pog.get(
                    "require_spec_product_fields",
                    parent_pog.get("require_spec_product_fields", False),
                )
            ),
            "require_visual_verification_on_paths": list(
                dict.fromkeys(
                    [
                        *(parent_pog.get("require_visual_verification_on_paths") or []),
                        *(child_pog.get("require_visual_verification_on_paths") or []),
                    ]
                )
            ),
        }
    return merged


DEFAULT_REQUIRED_PIPELINE_ACTIONS = frozenset({"git_push", "github_pr_create", "github_pr_merge"})


def _glob_matches_rel_path(rel_path: str, pattern: str) -> bool:
    norm = rel_path.replace("\\", "/").lstrip("./")
    pat = pattern.replace("\\", "/").lstrip("./")
    if not pat:
        return False
    if fnmatch.fnmatch(norm, pat):
        return True
    if pat.startswith("**/") and fnmatch.fnmatch(norm, pat[3:]):
        return True
    if "/" not in pat and fnmatch.fnmatch(os.path.basename(norm), pat):
        return True
    return False


def resolve_required_pipelines(
    policy: dict[str, Any],
    changed_files: list[str],
    *,
    action: str = "git_push",
) -> list[str]:
    """Return deduplicated required verify_pipeline names triggered by changed_files for the given write action."""
    rules = policy.get("required_pipelines")
    if not isinstance(rules, list) or not rules or not changed_files:
        return []
    norm_files = [str(f).replace("\\", "/").lstrip("./") for f in changed_files if str(f).strip()]
    if not norm_files:
        return []

    required: list[str] = []
    seen: set[str] = set()
    for rule in rules:
        if not isinstance(rule, dict):
            continue
        raw_actions = rule.get("enforce_on")
        if isinstance(raw_actions, list) and raw_actions:
            allowed_actions = {str(a).strip() for a in raw_actions if str(a).strip()}
        else:
            allowed_actions = set(DEFAULT_REQUIRED_PIPELINE_ACTIONS)
        if action not in allowed_actions:
            continue

        globs = rule.get("globs")
        if isinstance(globs, str):
            globs = [globs]
        if not isinstance(globs, list) or not globs:
            continue
        matched = any(
            _glob_matches_rel_path(rf, str(g))
            for rf in norm_files
            for g in globs
            if isinstance(g, str) and g.strip()
        )
        if not matched:
            continue

        raw_pipes = rule.get("pipelines")
        if isinstance(raw_pipes, str):
            raw_pipes = [raw_pipes]
        if not isinstance(raw_pipes, list):
            continue
        for p in raw_pipes:
            pname = str(p or "").strip()
            if pname and pname not in seen:
                seen.add(pname)
                required.append(pname)
    return required


def evaluate_product_ops_policy(
    policy: dict[str, Any],
    *,
    branch: str = "",
    changed_files: list[str] | None = None,
) -> dict[str, Any]:
    """Evaluate `.mcp-policy.json` `product_ops_governance` triggers for branch and changed files."""
    cfg = policy.get("product_ops_governance")
    if not isinstance(cfg, dict) or not bool(cfg.get("enabled", False)):
        return {
            "enabled": False,
            "require_product_ops_rubric": False,
            "require_spec_product_fields": False,
            "require_visual_verification": False,
            "matched_branch_rules": [],
            "matched_rubric_paths": [],
            "matched_visual_paths": [],
        }

    norm_branch = str(branch or "").strip()
    norm_files = [str(f).replace("\\", "/").lstrip("./") for f in (changed_files or []) if str(f).strip()]
    branch_globs = [str(g).strip() for g in (cfg.get("require_rubric_on_branches") or []) if str(g).strip()]
    rubric_path_globs = [str(g).strip() for g in (cfg.get("require_rubric_on_paths") or []) if str(g).strip()]
    visual_path_globs = [
        str(g).strip() for g in (cfg.get("require_visual_verification_on_paths") or []) if str(g).strip()
    ]

    matched_branches = [g for g in branch_globs if norm_branch and fnmatch.fnmatch(norm_branch, g)]
    matched_rubric_paths = [
        f for f in norm_files if any(_glob_matches_rel_path(f, g) for g in rubric_path_globs)
    ]
    matched_visual_paths = [
        f for f in norm_files if any(_glob_matches_rel_path(f, g) for g in visual_path_globs)
    ]

    return {
        "enabled": True,
        "require_product_ops_rubric": bool(matched_branches or matched_rubric_paths),
        "require_spec_product_fields": bool(cfg.get("require_spec_product_fields", False)),
        "require_visual_verification": bool(matched_visual_paths),
        "matched_branch_rules": matched_branches,
        "matched_rubric_paths": matched_rubric_paths[:20],
        "matched_visual_paths": matched_visual_paths[:20],
    }


def _read_policy_file(path: Path) -> tuple[dict[str, Any] | None, str | None]:
    if not path.is_file():
        return None, None
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(raw, dict):
            return raw, None
        return None, f"{path} must contain a JSON object."
    except Exception as exc:
        return None, f"Failed to parse {path}: {exc}"


def load_policy(project_dir: str, rel_path: str | None = None) -> dict[str, Any]:
    """Load root .mcp-policy.json and hierarchically merge any nested service/app policies along rel_path."""
    root = Path(os.path.realpath(project_dir))
    policy = default_policy()
    warnings: list[str] = []

    dirs_to_check: list[Path] = [root]
    if rel_path:
        norm_rel = rel_path.replace("\\", "/").strip("/")
        parts = Path(norm_rel).parent.parts
        cur = root
        for part in parts:
            if part in ("", "."):
                continue
            cur = cur / part
            dirs_to_check.append(cur)

    for idx, directory in enumerate(dirs_to_check):
        pfile = directory / POLICY_FILENAME
        raw, err = _read_policy_file(pfile)
        if err:
            warnings.append(err)
            continue
        if raw is None:
            continue

        # Rewrite relative reusable_paths / globs in nested service policies to repo-root relative paths
        if idx > 0:
            prefix = os.path.relpath(directory, root).replace(os.sep, "/")
            raw = _scope_nested_policy(raw, prefix)
        policy = _merge_policies(policy, raw, str(pfile))

    if warnings:
        policy["load_warnings"] = warnings
    return policy


def _prefix_glob(glob_pat: str, prefix: str) -> str:
    clean = glob_pat.replace("\\", "/").lstrip("/")
    if clean.startswith(prefix + "/"):
        return clean
    if clean.startswith("**/"):
        return f"{prefix}/{clean}"
    return f"{prefix}/{clean}"


def _scope_nested_policy(raw: dict[str, Any], prefix: str) -> dict[str, Any]:
    """Automatically scope a nested microservice/sub-app policy so its globs apply only within its directory."""
    scoped = dict(raw)
    if isinstance(raw.get("reusable_paths"), list):
        scoped["reusable_paths"] = [_prefix_glob(str(p), prefix) for p in raw["reusable_paths"]]
    for key in ("banned_calls", "banned_imports"):
        if isinstance(raw.get(key), list):
            new_rules = []
            for r in raw[key]:
                if not isinstance(r, dict):
                    continue
                nr = dict(r)
                globs = nr.get("file_globs")
                if isinstance(globs, list) and globs:
                    nr["file_globs"] = [_prefix_glob(str(g), prefix) for g in globs]
                else:
                    nr["file_globs"] = [f"{prefix}/**"]
                ex_globs = nr.get("exclude_globs")
                if isinstance(ex_globs, list) and ex_globs:
                    nr["exclude_globs"] = [_prefix_glob(str(g), prefix) for g in ex_globs]
                new_rules.append(nr)
            scoped[key] = new_rules
    if isinstance(raw.get("architecture_boundaries"), list):
        new_bounds = []
        for r in raw["architecture_boundaries"]:
            if not isinstance(r, dict):
                continue
            nr = dict(r)
            if nr.get("from_glob"):
                nr["from_glob"] = _prefix_glob(str(nr["from_glob"]), prefix)
            else:
                nr["from_glob"] = f"{prefix}/**"
            ex_globs = nr.get("exclude_globs")
            if isinstance(ex_globs, list) and ex_globs:
                nr["exclude_globs"] = [_prefix_glob(str(g), prefix) for g in ex_globs]
            new_bounds.append(nr)
        scoped["architecture_boundaries"] = new_bounds
    if isinstance(raw.get("scoped_rules"), list):
        new_scoped = []
        for entry in raw["scoped_rules"]:
            if not isinstance(entry, dict):
                continue
            ne = dict(entry)
            ne["glob"] = _prefix_glob(str(ne.get("glob", "**/*")), prefix)
            new_scoped.append(ne)
        scoped["scoped_rules"] = new_scoped
    if isinstance(raw.get("operational_guards"), dict):
        og = dict(raw["operational_guards"])
        if isinstance(og.get("protected_paths"), list):
            new_pp = []
            for item in og["protected_paths"]:
                if not isinstance(item, dict):
                    continue
                ni = dict(item)
                globs = ni.get("globs")
                if isinstance(globs, list) and globs:
                    ni["globs"] = [_prefix_glob(str(g), prefix) for g in globs]
                new_pp.append(ni)
            og["protected_paths"] = new_pp
        scoped["operational_guards"] = og
    return scoped


def infer_architecture_preset(project_dir: str, stacks: list[str]) -> str:
    """Infer the best architecture preset from folder layout and detected stacks."""
    root = Path(project_dir)
    if (root / "services").is_dir() or (root / "microservices").is_dir() or (
        (root / "apps").is_dir() and (root / "packages").is_dir()
    ):
        return "microservices"
    if "xcode/swift" in stacks and "nodejs" not in stacks:
        return "ios-mvvm"
    if "nodejs" in stacks:
        pkg_path = root / "package.json"
        try:
            pkg = json.loads(pkg_path.read_text(encoding="utf-8")) if pkg_path.is_file() else {}
            deps = {**(pkg.get("dependencies") or {}), **(pkg.get("devDependencies") or {})}
            if any(fw in deps for fw in ("react", "next", "vue", "nuxt", "svelte", "vite")):
                return "frontend"
        except Exception:
            pass
    if "java" in stacks and "nodejs" not in stacks:
        return "java-spring"
    if "dotnet" in stacks and "nodejs" not in stacks:
        return "dotnet-clean-arch"
    if "python" in stacks:
        return "python-backend"
    if "java" in stacks:
        return "java-spring"
    if "dotnet" in stacks:
        return "dotnet-clean-arch"
    if "xcode/swift" in stacks:
        return "ios-mvvm"
    return "microservices" if "docker" in stacks else "frontend"


def generate_starter_policy(stacks: list[str], preset: str = "auto", project_dir: str | None = None) -> dict[str, Any]:
    """Generate a tailored starter .mcp-policy.json for iOS MVVM, Microservices, Frontend, Python, Java Spring, or .NET."""
    stack_presets = stack_policy_presets()
    valid_presets = (*AVAILABLE_PRESETS, *tuple(k for k in stack_presets if k not in AVAILABLE_PRESETS))
    chosen = preset if preset in valid_presets and preset != "auto" else (
        infer_architecture_preset(project_dir, stacks) if project_dir else "frontend"
    )

    if chosen in stack_presets:
        return stack_presets[chosen]()

    if chosen == "ios-mvvm":
        return {
            "version": "1.0",
            "preset": "ios-mvvm",
            "check_syntax": True,
            "reusable_paths": [
                "Core",
                "Shared",
                "Utilities",
                "DesignSystem",
                "Components",
                "Sources/Core",
                "Sources/Shared",
            ],
            "banned_calls": [
                {
                    "id": "ios-no-fatal-error",
                    "pattern": "fatalError(",
                    "severity": "error",
                    "file_globs": ["*.swift"],
                    "message": "Avoid fatalError() in production iOS code.",
                    "replacement": "Throw a typed Error or return Result/Optional and handle gracefully in UI.",
                },
                {
                    "id": "ios-no-raw-print",
                    "pattern": "print(",
                    "severity": "warn",
                    "file_globs": ["**/Views/**/*.swift", "**/Services/**/*.swift"],
                    "message": "Avoid raw print() in production Swift code.",
                    "replacement": "Use os.Logger or the shared AppLogger helper.",
                },
            ],
            "banned_imports": [],
            "architecture_boundaries": [
                {
                    "id": "ios-views-no-persistence-import",
                    "from_glob": "**/Views/**/*.swift",
                    "forbid_import": "CoreData",
                    "severity": "error",
                    "message": "SwiftUI/UIKit Views must not import CoreData directly.",
                    "replacement": "Inject state and actions through a ViewModel.",
                },
                {
                    "id": "ios-views-no-network-singleton",
                    "from_glob": "**/Views/**/*.swift",
                    "forbid_pattern": "URLSession\\.shared",
                    "is_regex": True,
                    "severity": "error",
                    "message": "Views must not call URLSession.shared directly.",
                    "replacement": "Route network calls through a ViewModel -> Service/Repository.",
                },
            ],
            "scoped_rules": [
                {
                    "glob": "**/Views/**/*.swift",
                    "rules": [
                        "Keep Views declarative; move business logic and async networking to ViewModels.",
                        "Reuse components from DesignSystem/ or Components/ via find_reusable before creating new UI primitives.",
                    ],
                },
                {
                    "glob": "**/ViewModels/**/*.swift",
                    "rules": ["Annotate UI-driving ViewModels with @MainActor and depend on protocols for testability."],
                },
            ],
            "duplicate_check": {
                "enabled": True,
                "min_lines": 10,
                "similarity_threshold": 0.75,
                "min_ratio_floor": 0.12,
                "filter_boilerplate": True,
                "severity": "warn",
            },
            "size_limits": {
                "enabled": True,
                "max_file_lines": {"warn": 350, "error": 550},
                "max_function_lines": {"warn": 80, "error": 150},
                "exclude_globs": ["**/Generated/**", "**/*.generated.*", "**/*Tests.swift"],
            },
        }

    if chosen == "microservices":
        return {
            "version": "1.0",
            "preset": "microservices",
            "check_syntax": True,
            "reusable_paths": [
                "packages/shared",
                "libs/common",
                "shared",
                "common",
                "pkg/shared",
                "proto",
            ],
            "banned_calls": [
                {
                    "id": "no-eval",
                    "pattern": "eval",
                    "severity": "error",
                    "file_globs": ["*.py", "*.ts", "*.tsx", "*.js", "*.jsx"],
                    "message": "Avoid eval() across all services.",
                    "replacement": "Use explicit parsers or validated schema decoders.",
                }
            ],
            "banned_imports": [],
            "architecture_boundaries": [
                {
                    "id": "ms-no-cross-service-internal-import",
                    "from_glob": "services/**",
                    "forbid_import": "/internal/",
                    "severity": "error",
                    "message": "Services must not import another service's internal/ package directly.",
                    "replacement": "Communicate via shared contracts in packages/shared, proto/, or HTTP/gRPC clients.",
                }
            ],
            "scoped_rules": [
                {
                    "glob": "services/**",
                    "rules": [
                        "Respect service isolation: never access another service's database or internal modules directly.",
                        "Place a service-specific .mcp-policy.json inside any service folder to add stack-specific rules (Go, Java, Python, TS).",
                    ],
                }
            ],
            "duplicate_check": {
                "enabled": True,
                "min_lines": 6,
                "similarity_threshold": 0.75,
                "min_ratio_floor": 0.10,
                "filter_boilerplate": True,
                "severity": "warn",
            },
            "size_limits": {
                "enabled": True,
                "max_file_lines": {"warn": 350, "error": 550},
                "max_function_lines": {"warn": 80, "error": 150},
                "exclude_globs": ["**/Generated/**", "**/*.generated.*", "**/fixtures/**"],
            },
        }

    if chosen == "frontend":
        return {
            "version": "1.0",
            "preset": "frontend",
            "check_syntax": True,
            "reusable_paths": [
                "src/components/ui",
                "src/hooks",
                "src/lib",
                "src/utils",
                "src/shared",
                "components/ui",
                "lib",
            ],
            "banned_calls": [
                {
                    "id": "fe-no-eval",
                    "pattern": "eval",
                    "severity": "error",
                    "file_globs": ["*.ts", "*.tsx", "*.js", "*.jsx", "*.vue", "*.svelte"],
                    "message": "Avoid eval() in frontend code.",
                    "replacement": "Use JSON.parse() or a typed lookup map.",
                },
                {
                    "id": "fe-no-console-log",
                    "pattern": "console.log",
                    "severity": "warn",
                    "file_globs": ["src/**/*.ts", "src/**/*.tsx", "src/**/*.vue"],
                    "message": "Avoid raw console.log in production frontend source.",
                    "replacement": "Remove debug logs or use the shared logger utility.",
                },
            ],
            "banned_imports": [],
            "architecture_boundaries": [
                {
                    "id": "fe-ui-components-no-direct-api",
                    "from_glob": "**/components/ui/**",
                    "forbid_import": "/api/",
                    "severity": "error",
                    "message": "Reusable UI primitives must remain pure and not import API/service modules.",
                    "replacement": "Pass data and callbacks via props from container/page components.",
                },
                {
                    "id": "fe-components-no-raw-fetch",
                    "from_glob": "**/components/**",
                    "forbid_pattern": "\\bfetch\\s*\\(",
                    "is_regex": True,
                    "severity": "warn",
                    "message": "Avoid raw fetch() inside UI components.",
                    "replacement": "Use the shared API client or custom hook in src/hooks or src/lib.",
                },
            ],
            "scoped_rules": [
                {
                    "glob": "**/components/**",
                    "rules": [
                        "Check src/components/ui and src/hooks via find_reusable before building new UI primitives or hooks.",
                        "Keep presentational components stateless/pure where possible.",
                    ],
                }
            ],
            "duplicate_check": {
                "enabled": True,
                "min_lines": 6,
                "similarity_threshold": 0.75,
                "min_ratio_floor": 0.10,
                "filter_boilerplate": True,
                "severity": "warn",
            },
            "size_limits": {
                "enabled": True,
                "max_file_lines": {"warn": 350, "error": 550},
                "max_function_lines": {"warn": 80, "error": 150},
                "exclude_globs": ["**/Generated/**", "**/*.generated.*", "**/fixtures/**"],
            },
        }

    # python-backend
    return {
        "version": "1.0",
        "preset": "python-backend",
        "check_syntax": True,
        "reusable_paths": ["src/core", "src/shared", "src/utils", "app/core", "app/utils", "utils", "core"],
        "banned_calls": [
            {
                "id": "py-no-eval",
                "pattern": "eval",
                "severity": "error",
                "file_globs": ["*.py"],
                "message": "Avoid eval() in Python backend code.",
                "replacement": "Use json.loads() or ast.literal_eval().",
            },
            {
                "id": "py-no-exec",
                "pattern": "exec",
                "severity": "error",
                "file_globs": ["*.py"],
                "message": "Avoid dynamic exec() calls.",
                "replacement": "Refactor to explicit functions or dispatch tables.",
            },
        ],
        "banned_imports": [],
        "architecture_boundaries": [
            {
                "id": "py-routers-no-direct-db",
                "from_glob": "**/routers/**/*.py",
                "forbid_import": ".db",
                "severity": "error",
                "message": "API routers should not import DB layer directly.",
                "replacement": "Delegate to a service or repository layer.",
            }
        ],
        "scoped_rules": [
            {
                "glob": "**/*.py",
                "rules": ["Reuse helpers from core/ or utils/ via find_reusable before creating duplicates."],
            }
        ],
        "duplicate_check": {"enabled": True, "min_lines": 6, "similarity_threshold": 0.75, "severity": "warn"},
    }


@lru_cache(maxsize=512)
def _glob_to_regex(pat: str) -> re.Pattern[str]:
    """Convert a POSIX glob (supporting ** for zero-or-more path segments) into a compiled regex."""
    norm = pat.replace("\\", "/").strip()
    out: list[str] = ["^"]
    i = 0
    n = len(norm)
    while i < n:
        if norm[i : i + 3] == "**/":
            out.append("(?:.*/)?")
            i += 3
        elif norm[i : i + 2] == "**":
            out.append(".*")
            i += 2
        elif norm[i] == "*":
            out.append("[^/]*")
            i += 1
        elif norm[i] == "?":
            out.append("[^/]")
            i += 1
        else:
            out.append(re.escape(norm[i]))
            i += 1
    out.append("$")
    return re.compile("".join(out))


def _matches_any_glob(rel_path: str, globs: list[str] | None) -> bool:
    if not globs:
        return True
    norm = rel_path.replace("\\", "/").lstrip("/")
    basename = os.path.basename(norm)
    for g in globs:
        pat = str(g).replace("\\", "/").lstrip("/")
        if not pat:
            continue
        if "/" not in pat:
            if fnmatch.fnmatch(basename, pat) or fnmatch.fnmatch(norm, pat):
                return True
        else:
            if _glob_to_regex(pat).match(norm):
                return True
    return False


def get_scoped_rules_for_file(rel_path: str, policy: dict[str, Any]) -> list[str]:
    matched: list[str] = []
    for entry in policy.get("scoped_rules") or []:
        if not isinstance(entry, dict):
            continue
        glob_pat = entry.get("glob")
        rules = entry.get("rules") or []
        if glob_pat and _matches_any_glob(rel_path, [str(glob_pat)]):
            for r in rules:
                if isinstance(r, str) and r not in matched:
                    matched.append(r)
    return matched


def _python_ast_call_name(node: ast.Call) -> str:
    func = node.func
    if isinstance(func, ast.Name):
        return func.id
    if isinstance(func, ast.Attribute):
        parts: list[str] = [func.attr]
        cur: Any = func.value
        while isinstance(cur, ast.Attribute):
            parts.append(cur.attr)
            cur = cur.value
        if isinstance(cur, ast.Name):
            parts.append(cur.id)
        parts.reverse()
        return ".".join(parts)
    return ""


def _check_banned_calls(
    rel_path: str,
    lang: str | None,
    raw_lines: list[str],
    sanitized_lines: list[str],
    rules: list[dict[str, Any]],
    *,
    py_tree: ast.AST | None = None,
) -> list[dict[str, Any]]:
    violations: list[dict[str, Any]] = []
    for rule in rules:
        if not isinstance(rule, dict):
            continue
        if not _matches_any_glob(rel_path, rule.get("file_globs")):
            continue
        if rule.get("exclude_globs") and _matches_any_glob(rel_path, rule.get("exclude_globs")):
            continue
        rule_id = str(rule.get("id", "banned-call"))
        pattern = str(rule.get("pattern", "")).strip()
        if not pattern:
            continue
        is_regex = bool(rule.get("is_regex", False))
        severity = str(rule.get("severity", "error")).lower()
        message = str(rule.get("message", f"Banned pattern '{pattern}' detected."))
        replacement = rule.get("replacement")

        if lang == "python" and py_tree is not None and not is_regex:
            target = pattern.rstrip("(")
            for node in ast.walk(py_tree):
                if isinstance(node, ast.Call):
                    call_name = _python_ast_call_name(node)
                    if call_name == target or call_name.endswith(f".{target}"):
                        violations.append(
                            {
                                "rule_id": rule_id,
                                "severity": severity,
                                "file": rel_path,
                                "line": node.lineno,
                                "message": message,
                                "replacement": replacement,
                                "matched": call_name,
                            }
                        )
            continue

        try:
            if is_regex:
                regex = re.compile(pattern)
            else:
                clean_pat = pattern.rstrip("(")
                regex = re.compile(rf"\b{re.escape(clean_pat)}\s*\(")
        except re.error as exc:
            violations.append(
                {
                    "rule_id": rule_id,
                    "severity": "warn",
                    "file": rel_path,
                    "line": 1,
                    "message": f"Invalid regex in policy rule '{rule_id}': {exc}",
                    "replacement": "Fix the regex pattern in .mcp-policy.json.",
                }
            )
            continue

        for idx, code_part in enumerate(sanitized_lines, start=1):
            if regex.search(code_part):
                raw_snippet = raw_lines[idx - 1].strip()[:120] if idx - 1 < len(raw_lines) else code_part.strip()[:120]
                violations.append(
                    {
                        "rule_id": rule_id,
                        "severity": severity,
                        "file": rel_path,
                        "line": idx,
                        "message": message,
                        "replacement": replacement,
                        "matched": raw_snippet,
                    }
                )
    return violations


def _check_imports_and_boundaries(
    rel_path: str,
    raw_lines: list[str],
    sanitized_lines: list[str],
    imports: list[ImportRecord],
    banned_imports: list[dict[str, Any]],
    boundaries: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    violations: list[dict[str, Any]] = []
    for rule in banned_imports:
        if not isinstance(rule, dict):
            continue
        if not _matches_any_glob(rel_path, rule.get("file_globs")):
            continue
        if rule.get("exclude_globs") and _matches_any_glob(rel_path, rule.get("exclude_globs")):
            continue
        mod = str(rule.get("module", "")).strip()
        if not mod:
            continue
        for rec in imports:
            imp = rec.target
            if imp == mod or imp.startswith(mod + ".") or imp.startswith(mod + "/"):
                violations.append(
                    {
                        "rule_id": str(rule.get("id", "banned-import")),
                        "severity": str(rule.get("severity", "error")).lower(),
                        "file": rel_path,
                        "line": rec.line,
                        "message": str(rule.get("message", f"Import '{mod}' is disallowed.")),
                        "replacement": rule.get("replacement"),
                        "matched": imp,
                    }
                )

    for rule in boundaries:
        if not isinstance(rule, dict):
            continue
        from_glob = rule.get("from_glob")
        if not from_glob or not _matches_any_glob(rel_path, [str(from_glob)]):
            continue
        if rule.get("exclude_globs") and _matches_any_glob(rel_path, rule.get("exclude_globs")):
            continue

        rule_id = str(rule.get("id", "arch-boundary"))
        severity = str(rule.get("severity", "error")).lower()
        message = str(rule.get("message", f"Architecture boundary violation in '{rel_path}'."))
        replacement = rule.get("replacement")

        forbid_import = str(rule.get("forbid_import", "")).strip()
        if forbid_import:
            for rec in imports:
                imp = rec.target
                if forbid_import in imp or fnmatch.fnmatch(imp, forbid_import):
                    violations.append(
                        {
                            "rule_id": rule_id,
                            "severity": severity,
                            "file": rel_path,
                            "line": rec.line,
                            "message": message,
                            "replacement": replacement,
                            "matched": imp,
                        }
                    )

        # Supports single-module architectures (e.g. Swift iOS apps) where types are visible without imports
        forbid_pattern = str(rule.get("forbid_pattern", "")).strip()
        if forbid_pattern:
            is_regex = bool(rule.get("is_regex", False))
            try:
                regex = re.compile(forbid_pattern) if is_regex else re.compile(re.escape(forbid_pattern))
            except re.error as exc:
                violations.append(
                    {
                        "rule_id": rule_id,
                        "severity": "warn",
                        "file": rel_path,
                        "line": 1,
                        "message": f"Invalid forbid_pattern regex in rule '{rule_id}': {exc}",
                        "replacement": "Fix forbid_pattern in .mcp-policy.json.",
                    }
                )
                continue
            for idx, code_part in enumerate(sanitized_lines, start=1):
                if regex.search(code_part):
                    raw_snippet = raw_lines[idx - 1].strip()[:120] if idx - 1 < len(raw_lines) else code_part.strip()[:120]
                    violations.append(
                        {
                            "rule_id": rule_id,
                            "severity": severity,
                            "file": rel_path,
                            "line": idx,
                            "message": message,
                            "replacement": replacement,
                            "matched": raw_snippet,
                        }
                    )
    return violations


def _parse_size_thresholds(raw: Any) -> tuple[int | None, int | None]:
    """Parse scalar (error limit) or {warn, error} dict into (warn_limit, error_limit)."""
    if isinstance(raw, (int, float)) and not isinstance(raw, bool):
        val = int(raw)
        return (None, val if val > 0 else None)
    if isinstance(raw, dict):
        w = raw.get("warn")
        e = raw.get("error")
        warn_lim = int(w) if isinstance(w, (int, float)) and not isinstance(w, bool) and int(w) > 0 else None
        err_lim = int(e) if isinstance(e, (int, float)) and not isinstance(e, bool) and int(e) > 0 else None
        return (warn_lim, err_lim)
    return (None, None)


def _check_size_limits(
    rel_path: str,
    raw_lines: list[str],
    symbols: list[Any],
    size_cfg: dict[str, Any],
) -> list[dict[str, Any]]:
    """Enforce language-agnostic max_file_lines and max_function_lines limits."""
    if not isinstance(size_cfg, dict) or not size_cfg.get("enabled", False):
        return []
    exclude_globs = size_cfg.get("exclude_globs")
    if isinstance(exclude_globs, list) and exclude_globs and _matches_any_glob(rel_path, exclude_globs):
        return []

    violations: list[dict[str, Any]] = []
    line_count = len(raw_lines)
    file_warn, file_err = _parse_size_thresholds(size_cfg.get("max_file_lines"))
    if file_err is not None and line_count > file_err:
        violations.append(
            {
                "rule_id": "max-file-lines",
                "severity": "error",
                "file": rel_path,
                "line": line_count,
                "message": f"File has {line_count} lines (exceeds max_file_lines error limit of {file_err}).",
                "replacement": "Split cohesive responsibilities into smaller focused modules or view/service files.",
            }
        )
    elif file_warn is not None and line_count > file_warn:
        violations.append(
            {
                "rule_id": "max-file-lines",
                "severity": "warn",
                "file": rel_path,
                "line": line_count,
                "message": f"File has {line_count} lines (exceeds max_file_lines warning threshold of {file_warn}).",
                "replacement": "Consider extracting cohesive helpers or subviews before this file grows further.",
            }
        )

    fn_warn, fn_err = _parse_size_thresholds(size_cfg.get("max_function_lines"))
    if fn_warn is not None or fn_err is not None:
        for sym in symbols:
            kind = getattr(sym, "kind", "")
            if kind not in ("function", "method"):
                continue
            start_ln = int(getattr(sym, "start_line", 1) or 1)
            end_ln = int(getattr(sym, "end_line", start_ln) or start_ln)
            span = max(1, end_ln - start_ln + 1)
            name = getattr(sym, "name", "function")
            if fn_err is not None and span > fn_err:
                violations.append(
                    {
                        "rule_id": "max-function-lines",
                        "severity": "error",
                        "file": rel_path,
                        "line": start_ln,
                        "message": f"{kind.capitalize()} '{name}' spans {span} lines (exceeds max_function_lines error limit of {fn_err}).",
                        "replacement": "Extract cohesive helper functions so each unit stays concise and testable.",
                    }
                )
            elif fn_warn is not None and span > fn_warn:
                violations.append(
                    {
                        "rule_id": "max-function-lines",
                        "severity": "warn",
                        "file": rel_path,
                        "line": start_ln,
                        "message": f"{kind.capitalize()} '{name}' spans {span} lines (exceeds max_function_lines warning threshold of {fn_warn}).",
                        "replacement": "Consider decomposing this function into smaller cohesive helpers.",
                    }
                )
    return violations


def evaluate_file_compliance(
    project_dir: str,
    rel_path: str,
    source: str,
    *,
    policy: dict[str, Any] | None = None,
    indexer: CodeIndexer | None = None,
    run_duplicate_check: bool = True,
    skip_sync: bool = False,
) -> dict[str, Any]:
    """Run deterministic syntax, banned-call, boundary, and reuse/duplicate checks on one file."""
    norm_rel = rel_path.replace("\\", "/")
    pol = policy if policy is not None else load_policy(project_dir, rel_path=norm_rel)
    lang = detect_language(norm_rel)
    findings: list[dict[str, Any]] = []

    # Single-pass Python AST parse shared by syntax check, import extraction, and banned-call AST check
    py_tree: ast.AST | None = None
    if lang == "python":
        try:
            py_tree = ast.parse(source, filename=norm_rel)
        except SyntaxError as exc:
            if pol.get("check_syntax", True):
                findings.append(
                    {
                        "rule_id": "syntax-error",
                        "severity": "error",
                        "file": norm_rel,
                        "line": exc.lineno or 1,
                        "message": f"Python syntax error: {exc.msg}",
                        "replacement": "Fix the syntax error before committing this patch.",
                    }
                )
    elif pol.get("check_syntax", True) and norm_rel.lower().endswith(".json"):
        try:
            json.loads(source)
        except json.JSONDecodeError as exc:
            findings.append(
                {
                    "rule_id": "json-syntax-error",
                    "severity": "error",
                    "file": norm_rel,
                    "line": exc.lineno,
                    "message": f"Invalid JSON: {exc.msg}",
                    "replacement": "Fix JSON formatting.",
                }
            )

    _lang, symbols, import_records = extract_file_intel_detailed(norm_rel, source, py_tree=py_tree)
    raw_lines = source.splitlines()
    sanitized_lines = strip_comments_and_strings(source, lang).splitlines()

    findings.extend(_check_size_limits(norm_rel, raw_lines, symbols, pol.get("size_limits") or {}))

    findings.extend(
        _check_banned_calls(
            norm_rel,
            lang,
            raw_lines,
            sanitized_lines,
            pol.get("banned_calls") or [],
            py_tree=py_tree,
        )
    )
    findings.extend(
        _check_imports_and_boundaries(
            norm_rel,
            raw_lines,
            sanitized_lines,
            import_records,
            pol.get("banned_imports") or [],
            pol.get("architecture_boundaries") or [],
        )
    )

    dup_cfg = pol.get("duplicate_check") or {}
    if run_duplicate_check and dup_cfg.get("enabled", True) and indexer is not None:
        dups = indexer.find_duplicates(
            project_dir,
            norm_rel,
            source,
            min_lines=int(dup_cfg.get("min_lines", 6)),
            similarity_threshold=float(dup_cfg.get("similarity_threshold", 0.75)),
            min_ratio_floor=float(dup_cfg.get("min_ratio_floor", 0.10)),
            filter_boilerplate=bool(dup_cfg.get("filter_boilerplate", True)),
            reusable_paths=pol.get("reusable_paths") or list(DEFAULT_REUSABLE_PATHS),
            skip_sync=skip_sync,
        )
        dup_sev = str(dup_cfg.get("severity", "warn")).lower()
        err_thresh = dup_cfg.get("error_overlap_threshold")
        err_thresh_f = float(err_thresh) if isinstance(err_thresh, (int, float)) and not isinstance(err_thresh, bool) else None
        for d in dups:
            sev = "error" if (err_thresh_f is not None and d["similarity"] >= err_thresh_f) else dup_sev
            findings.append(
                {
                    "rule_id": "code-reuse-duplicate",
                    "severity": sev,
                    "file": norm_rel,
                    "line": d["target_line"],
                    "message": (
                        f"Code block overlaps ({int(d['similarity'] * 100)}%) with existing "
                        f"{d['existing_file']}:{d['existing_line']}."
                    ),
                    "replacement": f"Inspect and reuse existing logic in {d['existing_file']} instead of duplicating.",
                    "existing_file": d["existing_file"],
                    "existing_line": d["existing_line"],
                }
            )

    errors = [f for f in findings if f.get("severity") == "error"]
    warnings = [f for f in findings if f.get("severity") != "error"]
    scoped = get_scoped_rules_for_file(norm_rel, pol)

    return {
        "ok": len(errors) == 0,
        "file": norm_rel,
        "policy_sources": pol.get("sources") or [pol.get("source")],
        "error_count": len(errors),
        "warning_count": len(warnings),
        "errors": errors,
        "warnings": warnings,
        "scoped_rules": scoped,
    }
