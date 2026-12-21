"""Tests for multi-stack project detection (Xcode + Node.js + Docker)."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from local_dev_mcp.tools.node import build_script_cmd, detect_package_manager
from local_dev_mcp.tools.workspace import detect_project_stacks


class TestProjectDetection(unittest.TestCase):
    def test_monorepo_xcode_node_docker(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "App.xcodeproj").mkdir()
            (root / "Package.swift").write_text("// swift-tools-version: 6.0\n", encoding="utf-8")
            (root / "compose.yml").write_text("services:\n  api:\n    image: node:22\n", encoding="utf-8")
            (root / "Dockerfile").write_text("FROM node:22-alpine\n", encoding="utf-8")
            (root / "pnpm-lock.yaml").write_text("lockfileVersion: '9.0'\n", encoding="utf-8")
            (root / "package.json").write_text(
                json.dumps({
                    "name": "fullstack-app",
                    "scripts": {"dev": "next dev", "test": "vitest run", "lint": "eslint ."},
                    "dependencies": {"next": "15.0.0", "react": "19.0.0"},
                    "devDependencies": {"typescript": "5.7.0", "vitest": "2.0.0"},
                }),
                encoding="utf-8",
            )

            info = detect_project_stacks(str(root))
            self.assertIn("xcode/swift", info["stacks"])
            self.assertIn("nodejs", info["stacks"])
            self.assertIn("docker", info["stacks"])
            self.assertEqual(info["nodejs"]["package_manager"], "pnpm")
            self.assertIn("next.js", info["nodejs"]["frameworks"])
            self.assertIn("vitest", info["nodejs"]["frameworks"])
            self.assertEqual(detect_package_manager(str(root)), "pnpm")
            self.assertEqual(
                build_script_cmd("pnpm", "test", ["--run"], workspace="web"),
                ["pnpm", "--filter", "web", "run", "test", "--", "--run"],
            )

    def test_monorepo_subprojects_and_overview_manifests(self) -> None:
        from local_dev_mcp.config import RootGuard, ServerConfig
        from local_dev_mcp.registry import ToolContext
        from local_dev_mcp.runner import CommandRunner
        from local_dev_mcp.services import ServiceManager
        from local_dev_mcp.tools.workspace import _handle_project_overview

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            (root / "docker-compose.yml").write_text("services: {}\n", encoding="utf-8")
            (root / "AGENTS.md").write_text("# Agent Rules\nAlways run tests.\n", encoding="utf-8")
            (root / "ARCHITECTURE.md").write_text("# Architecture\nMicroservices.\n", encoding="utf-8")
            (root / ".agent" / "rules").mkdir(parents=True)
            (root / ".agent" / "rules" / "README.md").write_text("# Rules Index\n", encoding="utf-8")

            py_svc = root / "services" / "vn30f-trader"
            py_svc.mkdir(parents=True)
            (py_svc / "Dockerfile").write_text("FROM python:3.12\n", encoding="utf-8")
            (py_svc / "pyproject.toml").write_text("[project]\nname = 'trader'\n", encoding="utf-8")

            rs_svc = root / "services" / "matching-engine"
            rs_svc.mkdir(parents=True)
            (rs_svc / "Cargo.toml").write_text("[package]\nname = 'engine'\n", encoding="utf-8")

            info = detect_project_stacks(str(root))
            self.assertIn("docker", info["stacks"])
            self.assertIn("python", info["stacks"])
            self.assertIn("rust", info["stacks"])
            self.assertIn("services/vn30f-trader/Dockerfile", info["docker"]["service_dockerfiles"])
            sub_paths = {s["path"]: s for s in info["subprojects"]}
            self.assertIn("services/vn30f-trader", sub_paths)
            self.assertIn("python", sub_paths["services/vn30f-trader"]["stacks"])
            self.assertIn("services/matching-engine", sub_paths)
            self.assertIn("rust", sub_paths["services/matching-engine"]["stacks"])

            cfg = ServerConfig(allowed_roots=[str(root)], agent_mode="off")
            ctx = ToolContext(
                config=cfg,
                guard=RootGuard(cfg),
                runner=CommandRunner(cfg, allow_agent_delegate=False),
                services=ServiceManager(cfg),
            )
            overview = _handle_project_overview({"project_dir": str(root)}, ctx)
            self.assertIn("AGENTS.md", overview["manifests"])
            self.assertIn("ARCHITECTURE.md", overview["manifests"])
            self.assertIn(".agent/rules/README.md", overview["manifests"])


if __name__ == "__main__":
    unittest.main()
