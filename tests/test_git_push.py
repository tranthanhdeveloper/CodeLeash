"""Unit tests for safe git_push guardrails and execution."""

from __future__ import annotations

import io
import json
import os
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

from local_dev_mcp.cli import build_registry
from local_dev_mcp.config import ServerConfig
from local_dev_mcp.protocol import MCPServer


def _git(cwd: Path, *args: str) -> str:
    res = subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        capture_output=True,
        text=True,
        check=True,
    )
    return res.stdout.strip()


class TestGitPush(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(os.path.realpath(self.tmp.name))
        self.state_dir = self.root / "_state"
        self.state_dir.mkdir(parents=True, exist_ok=True)

        # Bare local remote + working repo
        self.bare = self.root / "origin.git"
        self.bare.mkdir()
        _git(self.bare, "init", "--bare")

        self.repo = self.root / "repo"
        self.repo.mkdir()
        _git(self.repo, "init", "-b", "main")
        _git(self.repo, "config", "user.email", "test@local.dev")
        _git(self.repo, "config", "user.name", "Test User")
        (self.repo / "README.md").write_text("hello\n", encoding="utf-8")
        _git(self.repo, "add", "README.md")
        _git(self.repo, "commit", "-m", "init")
        _git(self.repo, "remote", "add", "origin", str(self.bare))
        _git(self.repo, "push", "-u", "origin", "main")

        # Create feature branch
        _git(self.repo, "checkout", "-b", "feat/test-push")
        (self.repo / "feature.txt").write_text("v1\n", encoding="utf-8")
        _git(self.repo, "add", "feature.txt")
        _git(self.repo, "commit", "-m", "feat: add feature")

        self.cfg = ServerConfig(
            allowed_roots=[str(self.repo)],
            audit_log_path=self.state_dir / "audit.jsonl",
            agent_mode="off",
        )
        self.registry = build_registry()
        self.out = io.StringIO()
        self.server = MCPServer(self.cfg, self.registry, stdout=self.out)

    def tearDown(self) -> None:
        self.server.shutdown()
        self.tmp.cleanup()

    def _call_raw(self, arguments: dict) -> dict:
        self.out.seek(0)
        self.out.truncate(0)
        self.server.handle_message(
            {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "git_push", "arguments": arguments}},
            threaded=False,
        )
        return json.loads(self.out.getvalue().strip())["result"]

    def test_blocks_protected_main_and_master(self) -> None:
        res_main = self._call_raw({"project_dir": str(self.repo), "branch": "main"})
        self.assertTrue(res_main.get("isError"))
        self.assertIn("protected branch", res_main["content"][0]["text"].lower())

        res_master = self._call_raw({"project_dir": str(self.repo), "branch": "master"})
        self.assertTrue(res_master.get("isError"))
        self.assertIn("protected branch", res_master["content"][0]["text"].lower())

        # Also block when currently checked out on main and branch is omitted
        _git(self.repo, "checkout", "main")
        res_cur = self._call_raw({"project_dir": str(self.repo)})
        self.assertTrue(res_cur.get("isError"))
        self.assertIn("protected branch", res_cur["content"][0]["text"].lower())

    def test_blocks_force_no_verify_refspec_and_flag_smuggling(self) -> None:
        bad_payloads = [
            {"project_dir": str(self.repo), "branch": "feat/test-push", "force": True},
            {"project_dir": str(self.repo), "branch": "feat/test-push", "no_verify": True},
            {"project_dir": str(self.repo), "branch": "feat/test-push", "delete": True},
            {"project_dir": str(self.repo), "branch": "--force"},
            {"project_dir": str(self.repo), "branch": "--no-verify"},
            {"project_dir": str(self.repo), "branch": "+feat/test-push"},
            {"project_dir": str(self.repo), "branch": "feat/test-push:main"},
            {"project_dir": str(self.repo), "branch": ":feat/test-push"},
            {"project_dir": str(self.repo), "remote": "--upload-pack=evil"},
            {"project_dir": str(self.repo), "remote": str(self.bare)},
        ]
        for payload in bad_payloads:
            res = self._call_raw(payload)
            self.assertTrue(res.get("isError"), f"Expected block for payload: {payload}")

    def test_blocks_branch_tracking_protected_upstream(self) -> None:
        _git(self.repo, "config", "branch.feat/test-push.merge", "refs/heads/main")
        res = self._call_raw({"project_dir": str(self.repo), "branch": "feat/test-push"})
        self.assertTrue(res.get("isError"))
        self.assertIn("protected upstream", res["content"][0]["text"].lower())

    def test_pushes_feature_branch_and_enforces_pre_push_hook(self) -> None:
        # Install a failing pre-push hook to prove --verify is enforced
        hook = self.repo / ".git" / "hooks" / "pre-push"
        hook.write_text("#!/bin/sh\necho 'hook-blocked' >&2\nexit 1\n", encoding="utf-8")
        hook.chmod(hook.stat().st_mode | stat.S_IEXEC)

        blocked = self._call_raw({"project_dir": str(self.repo), "set_upstream": True, "skip_quality_gate": True})
        self.assertFalse(blocked["structuredContent"]["ok"])
        self.assertIn("hook-blocked", blocked["structuredContent"]["stderr"])

        # Now make hook succeed and push cleanly
        hook.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        pushed = self._call_raw({"project_dir": str(self.repo), "set_upstream": True, "skip_quality_gate": True})
        sc = pushed["structuredContent"]
        self.assertTrue(sc["ok"], sc)
        self.assertEqual(sc["branch"], "feat/test-push")
        self.assertEqual(sc["refspec"], "refs/heads/feat/test-push:refs/heads/feat/test-push")

        # Verify remote actually received the branch
        remote_heads = _git(self.bare, "branch")
        self.assertIn("feat/test-push", remote_heads)


if __name__ == "__main__":
    unittest.main()
