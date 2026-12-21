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


if __name__ == "__main__":
    unittest.main()
