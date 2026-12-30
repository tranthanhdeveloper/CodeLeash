"""Java & Kotlin StackPack: Maven/Gradle detection, safe wrapper allowlists, compiler/JUnit failure parser, and Spring policy preset."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from . import StackPack

# javac / Maven compiler error:
# "[ERROR] /path/src/main/java/App.java:[42,15] cannot find symbol"
# or "src/main/java/App.java:42: error: cannot find symbol"
_MAVEN_JAVAC_RE = re.compile(
    r"^(?:\[ERROR\]\s+)?([^\s:]+\.java):\[(\d+),(\d+)\]\s*(?:error:\s*)?(.+)$"
)
_JAVAC_PLAIN_RE = re.compile(
    r"^([^\s:]+\.java):(\d+):\s+error:\s+(.+)$"
)
# Kotlin compiler (kotlinc / Gradle):
# "e: file:///path/App.kt:42:15 Unresolved reference: foo"
# or "e: /path/App.kt: (42, 15): Unresolved reference: foo"
_KOTLINC_RE = re.compile(
    r"^e:\s+(?:file://)?([^\s:]+\.kts?):(?:\s*\((\d+),\s*\d+\):|(\d+)(?::\d+)?)\s*(.+)$"
)
# Gradle JUnit test failure:
# "com.acme.OrderServiceTest > shouldRejectNegativeAmount() FAILED"
_GRADLE_TEST_FAIL_RE = re.compile(
    r"^([A-Za-z_][\w.$]+)\s+>\s+(.+?)\s+FAILED$"
)
# Maven Surefire summary failure:
# "[ERROR]   OrderServiceTest.shouldRejectNegativeAmount:42 expected: <true> but was: <false>"
_SUREFIRE_FAIL_RE = re.compile(
    r"^(?:\[ERROR\]\s+)?([A-Za-z_][\w.$]*Test\w*)\.([A-Za-z_]\w*):(\d+)\s+(.+)$"
)
# Java stack frame: "    at com.acme.OrderServiceTest.shouldFail(OrderServiceTest.java:42)"
_JAVA_STACK_RE = re.compile(
    r"^\s*at\s+([\w.$]+)\(([^():]+\.(?:java|kt)):(\d+)\)"
)


def detect_java_stack(root: Path, entries: list[str]) -> dict[str, Any] | None:
    has_maven = (root / "pom.xml").is_file()
    gradle_files = [
        name
        for name in ("build.gradle.kts", "build.gradle", "settings.gradle.kts", "settings.gradle")
        if (root / name).is_file()
    ]
    if not has_maven and not gradle_files:
        return None
    build_tool = "gradle" if gradle_files else "maven"
    wrappers = [w for w in ("mvnw", "gradlew") if (root / w).is_file()]
    return {
        "build_tool": build_tool,
        "manifests": [*(["pom.xml"] if has_maven else []), *gradle_files],
        "wrappers": [f"./{w}" for w in wrappers],
    }


def parse_java_failures(lines: list[str]) -> list[dict[str, Any]]:
    """Parse javac, kotlinc, Maven Surefire, and Gradle JUnit failure lines."""
    out: list[dict[str, Any]] = []
    n = len(lines)
    for i, raw in enumerate(lines):
        stripped = raw.strip()
        if not stripped:
            continue

        m = _MAVEN_JAVAC_RE.match(stripped)
        if m:
            out.append({
                "runner": "javac",
                "file": m.group(1),
                "line": int(m.group(2)),
                "message": m.group(4).strip(),
            })
            continue

        m = _JAVAC_PLAIN_RE.match(stripped)
        if m:
            out.append({
                "runner": "javac",
                "file": m.group(1),
                "line": int(m.group(2)),
                "message": m.group(3).strip(),
            })
            continue

        m = _KOTLINC_RE.match(stripped)
        if m:
            line_no = int(m.group(2) or m.group(3))
            out.append({
                "runner": "kotlinc",
                "file": m.group(1),
                "line": line_no,
                "message": m.group(4).strip(),
            })
            continue

        m = _SUREFIRE_FAIL_RE.match(stripped)
        if m:
            out.append({
                "runner": "junit",
                "test_name": f"{m.group(1)}.{m.group(2)}",
                "line": int(m.group(3)),
                "message": m.group(4).strip(),
            })
            continue

        m = _GRADLE_TEST_FAIL_RE.match(stripped)
        if m:
            cls_name, method_name = m.group(1), m.group(2).strip()
            found_file: str | None = None
            found_line: int | None = None
            err_msg = "JUnit test failed"
            for j in range(i + 1, min(n, i + 12)):
                sub = lines[j].strip()
                if not sub:
                    continue
                if "Exception" in sub or "Error" in sub or "Assertion" in sub:
                    if err_msg == "JUnit test failed":
                        err_msg = sub
                ms = _JAVA_STACK_RE.match(lines[j])
                if ms and found_file is None:
                    found_file = ms.group(2)
                    found_line = int(ms.group(3))
                    break
            item: dict[str, Any] = {
                "runner": "junit",
                "test_name": f"{cls_name}.{method_name}",
                "message": err_msg,
            }
            if found_file:
                item["file"] = found_file
            if found_line is not None:
                item["line"] = found_line
            out.append(item)
    return out


def java_spring_starter_policy() -> dict[str, Any]:
    return {
        "version": "1.0",
        "preset": "java-spring",
        "check_syntax": True,
        "reusable_paths": [
            "src/main/java/**/common",
            "src/main/java/**/shared",
            "src/main/java/**/util",
            "src/main/kotlin/**/common",
            "src/main/kotlin/**/shared",
        ],
        "banned_calls": [
            {
                "id": "java-no-sysout",
                "pattern": "System.out.println",
                "severity": "warn",
                "file_globs": ["src/main/**/*.java"],
                "message": "Avoid System.out.println in production Java code.",
                "replacement": "Use SLF4J Logger (log.info / log.debug).",
            },
            {
                "id": "java-no-print-stacktrace",
                "pattern": ".printStackTrace(",
                "severity": "error",
                "file_globs": ["src/main/**/*.java", "src/main/**/*.kt"],
                "message": "Avoid raw printStackTrace() in production code.",
                "replacement": "Log the exception with context via SLF4J or rethrow a domain exception.",
            },
        ],
        "banned_imports": [],
        "architecture_boundaries": [
            {
                "id": "spring-controller-no-repository-import",
                "from_glob": "**/controller/**/*.java",
                "forbid_import": ".repository.",
                "severity": "error",
                "message": "Controllers must not import repository packages directly.",
                "replacement": "Inject a Service layer between Controller and Repository.",
            }
        ],
        "scoped_rules": [
            {
                "glob": "**/controller/**/*",
                "rules": [
                    "Keep controllers thin: validate DTOs and delegate business logic to @Service classes.",
                ],
            },
            {
                "glob": "**/service/**/*",
                "rules": [
                    "Reuse existing helpers via find_reusable and keep @Transactional boundaries explicit.",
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
            "exclude_globs": ["**/generated/**", "**/target/**", "**/build/**", "**/*Test.java", "**/*Test.kt"],
        },
    }


_MVN_SAFE_SUBS = ["test", "verify", "compile", "test-compile", "package", "clean", "checkstyle:check", "spotless:check", "-v", "--version"]
_GRADLE_SAFE_SUBS = ["test", "check", "build", "compileJava", "compileKotlin", "compileTestJava", "clean", "spotlessCheck", "ktlintCheck", "detekt", "--version"]

JAVA_PACK = StackPack(
    name="java",
    extensions=(".java", ".kt", ".kts"),
    manifest_patterns=("pom.xml", "build.gradle.kts", "build.gradle", "settings.gradle.kts", "settings.gradle"),
    ignored_dirs=(".gradle", ".mvn", ".idea", "out", "target", "build"),
    verifiers={
        "mvn": _MVN_SAFE_SUBS,
        "gradle": _GRADLE_SAFE_SUBS,
        "javac": None,
        "ktlint": None,
    },
    job_binaries={
        "mvn": _MVN_SAFE_SUBS,
        "gradle": _GRADLE_SAFE_SUBS,
        "javac": None,
        "ktlint": None,
    },
    repo_check_binaries={
        "ktlint": None,
        "mvn": ["checkstyle:check", "spotless:check", "compile", "test-compile"],
        "gradle": ["check", "spotlessCheck", "ktlintCheck", "detekt"],
    },
    service_binaries=("java", "mvn", "gradle"),
    local_wrappers={
        "./mvnw": _MVN_SAFE_SUBS,
        "./gradlew": _GRADLE_SAFE_SUBS,
    },
    failure_parser=parse_java_failures,
    policy_preset="java-spring",
    starter_policy=java_spring_starter_policy,
    detector=detect_java_stack,
)
