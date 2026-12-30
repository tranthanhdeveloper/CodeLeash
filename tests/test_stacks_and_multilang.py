"""Tests for Phase 1-3 upgrades: StackPack architecture, Java/C# support, Playwright/JVM/.NET failure parsing, modern C#/Java lexer, namespace-aware impact, and pluggable ParserProvider."""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path

from codeleash.config import IGNORED_DIRS, RootGuard, ServerConfig
from codeleash.failure_parser import parse_test_failures, select_primary_failure_target
from codeleash.indexer import (
    CodeIndexer,
    ImportRecord,
    SymbolRecord,
    extract_file_intel_detailed,
    register_parser_provider,
    unregister_parser_provider,
)
from codeleash.lexer import strip_comments_and_strings
from codeleash.policy import AVAILABLE_PRESETS, generate_starter_policy, infer_architecture_preset
from codeleash.stacks import (
    StackPack,
    get_stack_pack,
    list_stack_packs,
    merged_job_binaries,
    merged_local_wrappers,
    merged_repo_check_binaries,
    merged_service_binaries,
    merged_verifiers,
    register_stack_pack,
    resolve_safe_local_wrapper,
    validate_stack_command_args,
)
from codeleash.tools.compliance import ALLOWED_REPO_CHECK_BINARIES
from codeleash.tools.jobs import ALLOWED_JOB_BINARIES
from codeleash.tools.processes import ALLOWED_SERVICE_BINARIES
from codeleash.tools.workspace import ALLOWED_VERIFIERS, detect_project_stacks


class TestStackPacksAndMultiLang(unittest.TestCase):
    def test_builtin_and_multilang_stack_packs_loaded(self) -> None:
        names = {p.name for p in list_stack_packs()}
        for expected in ("python", "nodejs", "xcode/swift", "go", "rust", "docker", "java", "dotnet"):
            self.assertIn(expected, names)

        # Ignored dirs include Java & .NET build outputs
        for d in (".gradle", ".mvn", ".idea", "bin", "obj", ".vs", "TestResults"):
            self.assertIn(d, IGNORED_DIRS)

        # Unified allowlists expose Java, .NET, and Playwright consistently
        self.assertIn("mvn", ALLOWED_VERIFIERS)
        self.assertIn("gradle", ALLOWED_VERIFIERS)
        self.assertIn("dotnet", ALLOWED_VERIFIERS)
        self.assertIn("playwright", ALLOWED_VERIFIERS["npx"] or [])
        self.assertIn("mvn", ALLOWED_JOB_BINARIES)
        self.assertIn("dotnet", ALLOWED_JOB_BINARIES)
        self.assertIn("dotnet", ALLOWED_REPO_CHECK_BINARIES)
        self.assertIn("dotnet", ALLOWED_SERVICE_BINARIES)
        self.assertIn("java", ALLOWED_SERVICE_BINARIES)

        wrappers = merged_local_wrappers()
        self.assertIn("./mvnw", wrappers)
        self.assertIn("./gradlew", wrappers)

    def test_custom_stack_pack_registration_extends_registry(self) -> None:
        custom = StackPack(
            name="elixir_test_custom",
            extensions=(".ex",),
            manifest_patterns=("mix.exs",),
            ignored_dirs=("_build", "deps"),
            verifiers={"mix": ["test", "compile"]},
            job_binaries={"mix": ["test", "compile"]},
            service_binaries=("mix",),
        )
        register_stack_pack(custom)
        try:
            self.assertIsNotNone(get_stack_pack("elixir_test_custom"))
            self.assertIn("mix", merged_verifiers())
            self.assertIn("mix", merged_job_binaries())
            self.assertIn("mix", merged_service_binaries())
            self.assertNotIn("mix", merged_repo_check_binaries())
        finally:
            from codeleash import stacks as stacks_mod

            stacks_mod._REGISTRY.pop("elixir_test_custom", None)

    def test_detect_java_maven_and_gradle_projects(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(os.path.realpath(tmp))
            (root / "pom.xml").write_text("<project></project>\n", encoding="utf-8")
            (root / "mvnw").write_text("#!/bin/sh\n", encoding="utf-8")

            det = detect_project_stacks(str(root))
            self.assertIn("java", det["stacks"])
            self.assertEqual(det["java"]["build_tool"], "maven")
            self.assertIn("./mvnw", det["java"]["wrappers"])
            self.assertEqual(infer_architecture_preset(str(root), det["stacks"]), "java-spring")

            policy = generate_starter_policy(det["stacks"], preset="auto", project_dir=str(root))
            self.assertEqual(policy["preset"], "java-spring")
            self.assertIn("java-spring", AVAILABLE_PRESETS)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(os.path.realpath(tmp))
            (root / "build.gradle.kts").write_text("plugins {}\n", encoding="utf-8")
            (root / "gradlew").write_text("#!/bin/sh\n", encoding="utf-8")

            det = detect_project_stacks(str(root))
            self.assertIn("java", det["stacks"])
            self.assertEqual(det["java"]["build_tool"], "gradle")
            self.assertIn("./gradlew", det["java"]["wrappers"])

    def test_detect_dotnet_solution_and_monorepo_subprojects(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(os.path.realpath(tmp))
            (root / "MyApp.sln").write_text("Microsoft Visual Studio Solution File\n", encoding="utf-8")
            (root / "global.json").write_text('{"sdk":{"version":"8.0.100"}}\n', encoding="utf-8")
            api_dir = root / "src" / "Api"
            api_dir.mkdir(parents=True)
            (api_dir / "Api.csproj").write_text("<Project Sdk=\"Microsoft.NET.Sdk.Web\" />\n", encoding="utf-8")

            det = detect_project_stacks(str(root))
            self.assertIn("dotnet", det["stacks"])
            self.assertEqual(det["dotnet"]["solutions"], ["MyApp.sln"])
            self.assertIn("src/Api/Api.csproj", det["dotnet"]["projects"])
            self.assertEqual(infer_architecture_preset(str(root), det["stacks"]), "dotnet-clean-arch")

            policy = generate_starter_policy(det["stacks"], preset="auto", project_dir=str(root))
            self.assertEqual(policy["preset"], "dotnet-clean-arch")
            self.assertIn("dotnet-clean-arch", AVAILABLE_PRESETS)

    def test_safe_local_wrapper_validation_and_symlink_blocking(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryDirectory() as outside:
            root = Path(os.path.realpath(tmp))
            sub = root / "module-a"
            sub.mkdir()
            mvnw = root / "mvnw"
            mvnw.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            os.chmod(mvnw, 0o755)
            outside_script = Path(outside) / "evil.sh"
            outside_script.write_text("#!/bin/sh\n", encoding="utf-8")
            os.symlink(str(outside_script), str(root / "gradlew"))

            guard = RootGuard(ServerConfig(allowed_roots=[str(root)]))
            # Resolves from subdir back to repo root ./mvnw
            resolved = resolve_safe_local_wrapper("./mvnw", str(sub), str(root), guard)
            self.assertEqual(os.path.realpath(resolved), os.path.realpath(str(mvnw)))

            # Non-executable wrapper is rejected
            os.chmod(mvnw, 0o644)
            with self.assertRaises(PermissionError):
                resolve_safe_local_wrapper("./mvnw", str(root), str(root), guard)
            os.chmod(mvnw, 0o755)

            # Symlink escaping approved root is blocked fail-closed
            with self.assertRaises(PermissionError):
                resolve_safe_local_wrapper("./gradlew", str(root), str(root), guard)

            # Repo-internal symlink wrapper is also blocked fail-closed
            os.unlink(root / "gradlew")
            internal_target = root / "other.sh"
            internal_target.write_text("#!/bin/sh\n", encoding="utf-8")
            os.chmod(internal_target, 0o755)
            os.symlink(str(internal_target), str(root / "gradlew"))
            with self.assertRaises(PermissionError):
                resolve_safe_local_wrapper("./gradlew", str(root), str(root), guard)

            # Arbitrary wrapper name is rejected
            with self.assertRaises(PermissionError):
                resolve_safe_local_wrapper("./evil.sh", str(root), str(root), guard)

            # Flag / secondary goal injection checks for Maven, Gradle, and .NET
            validate_stack_command_args("./mvnw", ["test", "-Dtest=OrderTest"], ["test", "verify"])
            validate_stack_command_args("./gradlew", [":app:test"], ["test", "check"])
            validate_stack_command_args("dotnet", ["build", "-c", "Release"], ["build", "test"])
            for bad_bin, bad_args, subs in [
                ("./mvnw", ["test", "-s", "/tmp/evil.xml"], ["test"]),
                ("./mvnw", ["test", "exec:exec"], ["test"]),
                ("./gradlew", ["test", "--init-script=/tmp/evil.gradle"], ["test"]),
                ("./gradlew", ["test", "publish"], ["test"]),
                ("dotnet", ["build", "--configfile", "evil.config"], ["build"]),
                ("dotnet", ["build", "-p:CustomAfterMicrosoftCommonTargets=evil.targets"], ["build"]),
            ]:
                with self.assertRaises(PermissionError):
                    validate_stack_command_args(bad_bin, bad_args, subs)

    def test_failure_parser_playwright_java_and_dotnet(self) -> None:
        pw_log = """
  1) [chromium] › e2e/extension.spec.ts:373:1 › PickSheet › extracts paginated table ─────────────

    Error: expect(locator).toContainText(expected) failed

    Locator:  locator('#status')
    Expected: "42 rows"
    Received: "10 rows"

      at e2e/extension.spec.ts:389:22
"""
        pw_parsed = parse_test_failures(pw_log)
        self.assertIn("playwright", pw_parsed["detected_runners"])
        self.assertEqual(pw_parsed["total_failures"], 1)
        f0 = pw_parsed["failures"][0]
        self.assertEqual(f0["file"], "e2e/extension.spec.ts")
        self.assertEqual(f0["line"], 389)
        self.assertIn("expect(locator).toContainText", f0["message"])
        target = select_primary_failure_target(pw_parsed["failures"], cwd="/tmp/proj", project_dir="/tmp/proj")
        self.assertEqual(target, ("e2e/extension.spec.ts", 389))

        java_log = """
[ERROR] /repo/src/main/java/com/acme/OrderService.java:[42,15] cannot find symbol
e: file:///repo/src/main/kotlin/com/acme/Billing.kt:19:8 Unresolved reference: amount
com.acme.OrderServiceTest > shouldRejectNegative() FAILED
    org.opentest4j.AssertionFailedError: expected: <true> but was: <false>
        at com.acme.OrderServiceTest.shouldRejectNegative(OrderServiceTest.java:58)
"""
        java_parsed = parse_test_failures(java_log)
        self.assertIn("javac", java_parsed["detected_runners"])
        self.assertIn("kotlinc", java_parsed["detected_runners"])
        self.assertIn("junit", java_parsed["detected_runners"])
        self.assertEqual(java_parsed["total_failures"], 3)

        dotnet_log = """
src/Api/Program.cs(42,15): error CS0103: The name 'foo' does not exist in the current context [/repo/src/Api/Api.csproj]
  Failed MyApp.Tests.OrderTests.ShouldRejectNegative [12 ms]
  Error Message:
   Assert.Throws() Failure: Expected ArgumentException
  Stack Trace:
     at MyApp.Tests.OrderTests.ShouldRejectNegative() in /repo/tests/OrderTests.cs:line 77
"""
        dn_parsed = parse_test_failures(dotnet_log)
        self.assertIn("msbuild", dn_parsed["detected_runners"])
        self.assertIn("dotnet_test", dn_parsed["detected_runners"])
        self.assertEqual(dn_parsed["total_failures"], 2)
        msbuild_item = next(x for x in dn_parsed["failures"] if x["runner"] == "msbuild")
        self.assertEqual(msbuild_item["code"], "CS0103")
        self.assertEqual(msbuild_item["line"], 42)
        test_item = next(x for x in dn_parsed["failures"] if x["runner"] == "dotnet_test")
        self.assertEqual(test_item["file"], "/repo/tests/OrderTests.cs")
        self.assertEqual(test_item["line"], 77)

    def test_csharp_modern_lexer_preserves_lines_and_strips_verbatim_raw_preprocessor(self) -> None:
        src = (
            "#region Imports\n"
            "using System;\n"
            "#endregion\n"
            'var path = @"C:\\temp\\""quoted""\\//not-a-comment\n'
            'line2";\n'
            'var interp = $@"val={dict["key"]}";\n'
            'var emptyRaw = """""";\n'
            'var raw = $$"""\n'
            "  class FakeInsideRaw { }\n"
            '  """;\n'
            "public class RealService { }\n"
        )
        san = strip_comments_and_strings(src, "csharp")
        self.assertEqual(len(san.splitlines()), len(src.splitlines()))
        self.assertNotIn("FakeInsideRaw", san)
        self.assertNotIn("#region", san)
        self.assertNotIn("dict", san)
        self.assertIn("public class RealService", san)

    def test_jvm_cs_parser_modern_constructs_and_namespace_aware_impact(self) -> None:
        cs_src = """
global using System.Threading.Tasks;
using Alias = Acme.Common.Clock;
namespace Acme.Billing;

[ApiController]
public sealed record OrderDto(string Id, decimal Amount);

public class OrderService
{
    public string Currency { get; set; } = "USD";

    [HttpPost("/orders")]
    public async Task<OrderDto>
        CreateOrderAsync(decimal amount)
    {
        return new OrderDto("1", amount);
    }

    public bool IsValid(decimal amount) => amount > 0;
}
"""
        lang, syms, imps = extract_file_intel_detailed("src/Billing/OrderService.cs", cs_src)
        self.assertEqual(lang, "csharp")
        sym_map = {s.name: s for s in syms}
        self.assertIn("OrderDto", sym_map)
        self.assertEqual(sym_map["OrderDto"].kind, "record")
        self.assertIn("OrderService", sym_map)
        self.assertEqual(sym_map["OrderService"].doc, "Acme.Billing.OrderService")
        self.assertIn("Currency", sym_map)
        self.assertEqual(sym_map["Currency"].kind, "property")
        self.assertIn("CreateOrderAsync", sym_map)
        self.assertIn("IsValid", sym_map)
        imp_targets = {i.target for i in imps}
        self.assertIn("System.Threading.Tasks", imp_targets)
        self.assertIn("Acme.Common.Clock", imp_targets)

        # Namespace-aware impact analysis in CodeIndexer
        with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryDirectory() as state_tmp:
            root = Path(os.path.realpath(tmp))
            (root / "BillingService.java").write_text(
                "package com.acme.billing;\npublic class OrderService {}\n",
                encoding="utf-8",
            )
            (root / "Controller.java").write_text(
                "package com.acme.web;\nimport com.acme.billing.OrderService;\npublic class OrderController {}\n",
                encoding="utf-8",
            )
            (root / "WildcardCaller.java").write_text(
                "package com.acme.jobs;\nimport com.acme.billing.*;\npublic class BillingJob {}\n",
                encoding="utf-8",
            )
            (root / "OtherCaller.java").write_text(
                "package com.other.web;\nimport com.other.shipping.OrderService;\npublic class ShippingController {}\n",
                encoding="utf-8",
            )
            (root / "SiblingCaller.java").write_text(
                "package com.acme.web;\nimport com.acme.billing.InvoiceService;\npublic class InvoiceController {}\n",
                encoding="utf-8",
            )

            indexer = CodeIndexer(state_dir=Path(state_tmp))
            impact = indexer.get_symbol_impact(str(root), "com.acme.billing.OrderService")
            caller_files = {item["file"] for item in impact["imported_by"]}
            self.assertIn("Controller.java", caller_files)
            self.assertIn("WildcardCaller.java", caller_files)
            self.assertNotIn("OtherCaller.java", caller_files)
            self.assertNotIn("SiblingCaller.java", caller_files)

    def test_pluggable_parser_provider_override(self) -> None:
        def _fake_ts_provider(rel_path: str, source: str) -> tuple[list[SymbolRecord], list[ImportRecord]]:
            return (
                [
                    SymbolRecord(
                        rel_path=rel_path,
                        language="java",
                        kind="class",
                        name="TreeSitterClass",
                        signature="class TreeSitterClass",
                        start_line=1,
                        end_line=1,
                        exported=True,
                        doc="via-provider",
                    )
                ],
                [ImportRecord(target="com.example.Dep", line=1, names=("Dep",))],
            )

        register_parser_provider("java", _fake_ts_provider)
        try:
            lang, syms, imps = extract_file_intel_detailed("App.java", "class Ignored {}")
            self.assertEqual(lang, "java")
            self.assertEqual(len(syms), 1)
            self.assertEqual(syms[0].name, "TreeSitterClass")
            self.assertEqual(imps[0].target, "com.example.Dep")
        finally:
            unregister_parser_provider("java")

        # Built-in parser restored after unregister
        _, syms_after, _ = extract_file_intel_detailed("App.java", "public class RealApp {}")
        self.assertEqual(syms_after[0].name, "RealApp")


if __name__ == "__main__":
    unittest.main()
