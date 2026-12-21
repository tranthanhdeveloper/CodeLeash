"""End-to-end adaptability tests across 3 architectures (iOS MVVM, Polyglot Microservices, Frontend) and 9 languages."""

from __future__ import annotations

import io
import json
import os
import tempfile
import unittest
from pathlib import Path

from local_dev_mcp.cli import build_registry
from local_dev_mcp.config import ServerConfig
from local_dev_mcp.protocol import MCPServer


class TestMultiProjectAdaptability(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(os.path.realpath(self.tmp.name))
        self.state_dir = self.root / "_state"
        self.state_dir.mkdir(parents=True, exist_ok=True)

        self.ios_repo = self.root / "ios_app"
        self.ms_repo = self.root / "microservices_monorepo"
        self.fe_repo = self.root / "frontend_web"
        for d in (self.ios_repo, self.ms_repo, self.fe_repo):
            d.mkdir(parents=True, exist_ok=True)

        self.cfg = ServerConfig(
            allowed_roots=[str(self.ios_repo), str(self.ms_repo), str(self.fe_repo)],
            audit_log_path=self.state_dir / "audit.jsonl",
        )
        self.registry = build_registry()
        self.out = io.StringIO()
        self.server = MCPServer(self.cfg, self.registry, stdout=self.out)

    def tearDown(self) -> None:
        self.server.services.stop_all()
        self.tmp.cleanup()

    def _call(self, name: str, arguments: dict) -> dict:
        self.out.seek(0)
        self.out.truncate(0)
        self.server.handle_message(
            {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": arguments}},
            threaded=False,
        )
        return json.loads(self.out.getvalue().strip())["result"]["structuredContent"]

    def test_ios_mvvm_preset_and_swift_single_module_boundaries(self) -> None:
        (self.ios_repo / "Package.swift").write_text("// swift-tools-version: 5.9\n", encoding="utf-8")
        (self.ios_repo / "DesignSystem").mkdir(parents=True, exist_ok=True)
        (self.ios_repo / "App" / "Views").mkdir(parents=True, exist_ok=True)
        (self.ios_repo / "App" / "Repositories").mkdir(parents=True, exist_ok=True)

        (self.ios_repo / "DesignSystem" / "PrimaryButton.swift").write_text(
            "import SwiftUI\n\n"
            "/// Reusable rounded CTA button\n"
            "public struct PrimaryButton: View {\n"
            "    public var body: some View { EmptyView() }\n"
            "}\n",
            encoding="utf-8",
        )
        (self.ios_repo / "App" / "Views" / "HomeView.swift").write_text(
            "import SwiftUI\n\n"
            "struct HomeView: View {\n"
            '    var body: some View { Text("Home") }\n'
            "}\n",
            encoding="utf-8",
        )
        (self.ios_repo / "App" / "Repositories" / "AlarmRepo.swift").write_text(
            "import Foundation\n\n"
            "final class AlarmRepo {\n"
            "    func sync() { _ = URLSession.shared }\n"
            "}\n",
            encoding="utf-8",
        )

        init_res = self._call("init_policy", {"project_dir": str(self.ios_repo)})
        self.assertTrue(init_res["ok"])
        self.assertEqual(init_res["preset"], "ios-mvvm")

        reuse = self._call("find_reusable", {"project_dir": str(self.ios_repo), "query": "button"})
        self.assertTrue(reuse["ok"])
        self.assertEqual(reuse["matches"][0]["name"], "PrimaryButton")
        self.assertTrue(reuse["matches"][0]["in_reusable_path"])

        bad_view = self._call(
            "apply_patch",
            {
                "project_dir": str(self.ios_repo),
                "file_path": "App/Views/HomeView.swift",
                "edits": [{"old_text": 'Text("Home")', "new_text": 'let _ = URLSession.shared; return Text("Home")'}],
            },
        )
        self.assertFalse(bad_view["ok"])
        self.assertTrue(bad_view["rolled_back"])
        self.assertEqual(bad_view["errors"][0]["rule_id"], "ios-views-no-network-singleton")

        ok_repo = self._call(
            "check_compliance",
            {"project_dir": str(self.ios_repo), "files": ["App/Repositories/AlarmRepo.swift"]},
        )
        self.assertTrue(ok_repo["ok"])

    def test_polyglot_microservices_hierarchical_policy_and_multilang_index(self) -> None:
        (self.ms_repo / "services" / "order-go").mkdir(parents=True, exist_ok=True)
        (self.ms_repo / "services" / "billing-java").mkdir(parents=True, exist_ok=True)
        (self.ms_repo / "services" / "notify-kt").mkdir(parents=True, exist_ok=True)
        (self.ms_repo / "services" / "engine-rs").mkdir(parents=True, exist_ok=True)
        (self.ms_repo / "services" / "mobile-dart").mkdir(parents=True, exist_ok=True)
        (self.ms_repo / "packages" / "shared").mkdir(parents=True, exist_ok=True)

        init_res = self._call("init_policy", {"project_dir": str(self.ms_repo)})
        self.assertTrue(init_res["ok"])
        self.assertEqual(init_res["preset"], "microservices")

        (self.ms_repo / "services" / "order-go" / ".mcp-policy.json").write_text(
            json.dumps(
                {
                    "banned_calls": [
                        {
                            "id": "go-no-fmt-println",
                            "pattern": "fmt.Println",
                            "severity": "error",
                            "file_globs": ["*.go"],
                            "message": "Use structured zap logger instead of fmt.Println.",
                            "replacement": "logger.Info(...)",
                        }
                    ],
                    "scoped_rules": [{"glob": "**/*.go", "rules": ["Propagate context.Context as first argument."]}],
                }
            ),
            encoding="utf-8",
        )

        (self.ms_repo / "services" / "order-go" / "handler.go").write_text(
            'package order\nimport "acme/shared/money"\n\n'
            "// CreateOrder creates a new order\n"
            "func CreateOrder(id string) error {\n    return nil\n}\n",
            encoding="utf-8",
        )
        (self.ms_repo / "services" / "billing-java" / "InvoiceService.java").write_text(
            "import acme.shared.Currency;\n\n"
            "// Computes monthly invoices\n"
            "public class InvoiceService {\n"
            "    public String generateInvoice(String id) {\n        return id;\n    }\n"
            "}\n",
            encoding="utf-8",
        )
        (self.ms_repo / "services" / "notify-kt" / "Notifier.kt").write_text(
            "import acme.shared.Template\n\n"
            "class Notifier {\n"
            "    suspend fun sendPush(userId: String) {\n    }\n"
            "}\n",
            encoding="utf-8",
        )
        (self.ms_repo / "services" / "engine-rs" / "lib.rs").write_text(
            "use std::collections::HashMap;\n\n"
            "pub fn match_orders(depth: usize) -> usize {\n    depth\n}\n",
            encoding="utf-8",
        )
        (self.ms_repo / "services" / "mobile-dart" / "formatter.dart").write_text(
            "import 'package:intl/intl.dart';\n\n"
            "class PriceFormatter {\n"
            "  String formatVnd(num amount) {\n    return amount.toString();\n  }\n"
            "}\n",
            encoding="utf-8",
        )
        (self.ms_repo / "packages" / "shared" / "currency.ts").write_text(
            "// Shared money formatter across web & APIs\n"
            "export function formatCurrency(amount: number): string {\n"
            "  return `${amount} VND`;\n"
            "}\n",
            encoding="utf-8",
        )

        go_out = self._call("get_file_outline", {"project_dir": str(self.ms_repo), "file_path": "services/order-go/handler.go"})
        self.assertEqual(go_out["language"], "go")
        self.assertEqual(go_out["symbols"][0]["name"], "CreateOrder")
        self.assertIn("Propagate context.Context", go_out["scoped_rules"][-1])

        java_out = self._call("get_file_outline", {"project_dir": str(self.ms_repo), "file_path": "services/billing-java/InvoiceService.java"})
        self.assertEqual(java_out["language"], "java")
        self.assertIn("InvoiceService", [s["name"] for s in java_out["symbols"]])
        self.assertIn("generateInvoice", [s["name"] for s in java_out["symbols"]])

        kt_out = self._call("get_file_outline", {"project_dir": str(self.ms_repo), "file_path": "services/notify-kt/Notifier.kt"})
        self.assertEqual(kt_out["language"], "kotlin")
        self.assertIn("sendPush", [s["name"] for s in kt_out["symbols"]])

        dart_out = self._call("get_file_outline", {"project_dir": str(self.ms_repo), "file_path": "services/mobile-dart/formatter.dart"})
        self.assertEqual(dart_out["language"], "dart")
        self.assertIn("PriceFormatter", [s["name"] for s in dart_out["symbols"]])

        bad_go = self._call(
            "apply_patch",
            {
                "project_dir": str(self.ms_repo),
                "file_path": "services/order-go/handler.go",
                "edits": [{"old_text": "return nil", "new_text": 'fmt.Println(id)\n    return nil'}],
            },
        )
        self.assertFalse(bad_go["ok"])
        self.assertTrue(bad_go["rolled_back"])
        self.assertEqual(bad_go["errors"][0]["rule_id"], "go-no-fmt-println")

        bad_cross_svc = self._call(
            "apply_patch",
            {
                "project_dir": str(self.ms_repo),
                "file_path": "services/order-go/handler.go",
                "edits": [
                    {
                        "old_text": 'import "acme/shared/money"',
                        "new_text": 'import "acme/billing/internal/db"',
                    }
                ],
            },
        )
        self.assertFalse(bad_cross_svc["ok"])
        self.assertEqual(bad_cross_svc["errors"][0]["rule_id"], "ms-no-cross-service-internal-import")

    def test_frontend_preset_vue_and_tsx_boundaries(self) -> None:
        (self.fe_repo / "package.json").write_text(
            json.dumps({"name": "web-app", "dependencies": {"next": "15.0.0", "react": "19.0.0"}}),
            encoding="utf-8",
        )
        (self.fe_repo / "src" / "components" / "ui").mkdir(parents=True, exist_ok=True)
        (self.fe_repo / "src" / "hooks").mkdir(parents=True, exist_ok=True)

        (self.fe_repo / "src" / "hooks" / "useDebounce.ts").write_text(
            "// Debounces rapid input updates\n"
            "export function useDebounce(value: string, delay: number) {\n"
            "  return value;\n"
            "}\n",
            encoding="utf-8",
        )
        (self.fe_repo / "src" / "components" / "ui" / "Card.vue").write_text(
            "<template><div class='card'><slot /></div></template>\n"
            "<script setup lang='ts'>\n"
            "import { ref } from 'vue'\n"
            "export function formatTitle(t: string) {\n"
            "  return t.trim()\n"
            "}\n"
            "</script>\n",
            encoding="utf-8",
        )

        init_res = self._call("init_policy", {"project_dir": str(self.fe_repo)})
        self.assertTrue(init_res["ok"])
        self.assertEqual(init_res["preset"], "frontend")

        vue_out = self._call("get_file_outline", {"project_dir": str(self.fe_repo), "file_path": "src/components/ui/Card.vue"})
        self.assertEqual(vue_out["symbols"][0]["name"], "formatTitle")
        self.assertIn("vue", vue_out["imports"])

        bad_ui = self._call(
            "apply_patch",
            {
                "project_dir": str(self.fe_repo),
                "file_path": "src/components/ui/Card.vue",
                "edits": [{"old_text": "import { ref } from 'vue'", "new_text": "import { ref } from 'vue'\nimport { getOrders } from '@/api/orders'"}],
            },
        )
        self.assertFalse(bad_ui["ok"])
        self.assertTrue(bad_ui["rolled_back"])
        self.assertEqual(bad_ui["errors"][0]["rule_id"], "fe-ui-components-no-direct-api")


if __name__ == "__main__":
    unittest.main()
