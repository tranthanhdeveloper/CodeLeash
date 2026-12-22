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
from unittest import mock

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
        self.assertEqual(sc["merged_pr_check"]["skipped_reason"], "local_remote")

        # Verify remote actually received the branch
        remote_heads = _git(self.bare, "branch")
        self.assertIn("feat/test-push", remote_heads)

    def _with_fake_gh(self, script_body: str):
        """Point origin fetch URL to a GitHub URL while keeping push URL local to self.bare, and prepend fake `gh` to PATH."""
        _git(self.repo, "remote", "set-url", "origin", "https://github.com/example/demo.git")
        _git(self.repo, "remote", "set-url", "--push", "origin", str(self.bare))
        bin_dir = self.root / "_fake_bin"
        bin_dir.mkdir(exist_ok=True)
        gh_path = bin_dir / "gh"
        gh_path.write_text("#!/bin/sh\n" + script_body + "\n", encoding="utf-8")
        gh_path.chmod(gh_path.stat().st_mode | stat.S_IEXEC)
        new_path = f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}"
        return mock.patch.dict(os.environ, {"PATH": new_path})

    def test_blocks_push_to_branch_with_merged_pr_and_no_open_pr(self) -> None:
        payload = json.dumps(
            [
                {
                    "number": 5,
                    "state": "MERGED",
                    "title": "feat: test push",
                    "url": "https://github.com/example/demo/pull/5",
                    "mergedAt": "2026-12-20T10:00:00Z",
                    "baseRefName": "main",
                }
            ]
        )
        with self._with_fake_gh(f"printf '%s\\n' '{payload}'"):
            res = self._call_raw({"project_dir": str(self.repo), "skip_quality_gate": True})

        sc = res["structuredContent"]
        self.assertFalse(sc["ok"])
        self.assertTrue(sc["merged_pr_blocked"])
        self.assertEqual(sc["merged_prs"][0]["number"], 5)
        self.assertEqual(sc["next_action"]["tool"], "git_checkout")
        self.assertEqual(sc["next_action"]["args"]["branch"], "main")
        self.assertIn("#5", sc["error"])
        # Confirm nothing was pushed to bare remote
        self.assertNotIn("feat/test-push", _git(self.bare, "branch"))

    def test_allows_push_when_branch_has_both_merged_and_open_pr(self) -> None:
        payload = json.dumps(
            [
                {
                    "number": 5,
                    "state": "MERGED",
                    "title": "feat: old",
                    "url": "https://github.com/example/demo/pull/5",
                    "mergedAt": "2026-12-20T10:00:00Z",
                    "baseRefName": "main",
                },
                {
                    "number": 9,
                    "state": "OPEN",
                    "title": "feat: active",
                    "url": "https://github.com/example/demo/pull/9",
                    "mergedAt": None,
                    "baseRefName": "main",
                },
            ]
        )
        with self._with_fake_gh(f"printf '%s\\n' '{payload}'"):
            res = self._call_raw({"project_dir": str(self.repo), "skip_quality_gate": True})

        sc = res["structuredContent"]
        self.assertTrue(sc["ok"], sc)
        self.assertTrue(sc["merged_pr_check"]["checked"])
        self.assertFalse(sc["merged_pr_check"]["blocked"])
        self.assertEqual(sc["merged_pr_check"]["open_pr_count"], 1)
        self.assertIn("feat/test-push", _git(self.bare, "branch"))

    def test_allows_push_to_merged_pr_branch_with_explicit_override(self) -> None:
        payload = json.dumps(
            [
                {
                    "number": 5,
                    "state": "MERGED",
                    "title": "feat: old",
                    "url": "https://github.com/example/demo/pull/5",
                    "mergedAt": "2026-12-20T10:00:00Z",
                    "baseRefName": "main",
                }
            ]
        )
        with self._with_fake_gh(f"printf '%s\\n' '{payload}'"):
            res = self._call_raw(
                {
                    "project_dir": str(self.repo),
                    "skip_quality_gate": True,
                    "allow_merged_pr_branch": True,
                }
            )

        sc = res["structuredContent"]
        self.assertTrue(sc["ok"], sc)
        self.assertEqual(sc["merged_pr_check"]["skipped_reason"], "override_allowed")
        self.assertIn("feat/test-push", _git(self.bare, "branch"))

    def test_dry_run_on_merged_pr_branch_reports_status_without_pushing(self) -> None:
        payload = json.dumps(
            [
                {
                    "number": 5,
                    "state": "MERGED",
                    "title": "feat: old",
                    "url": "https://github.com/example/demo/pull/5",
                    "mergedAt": "2026-12-20T10:00:00Z",
                    "baseRefName": "main",
                }
            ]
        )
        with self._with_fake_gh(f"printf '%s\\n' '{payload}'"):
            res = self._call_raw({"project_dir": str(self.repo), "dry_run": True})

        sc = res["structuredContent"]
        self.assertTrue(sc["ok"], sc)
        self.assertTrue(sc["dry_run"])
        self.assertTrue(sc["merged_pr_check"]["blocked"])
        self.assertNotIn("feat/test-push", _git(self.bare, "branch"))

    def test_fails_open_when_gh_cli_errors_or_returns_invalid_json(self) -> None:
        with self._with_fake_gh("echo 'not logged into any GitHub hosts' >&2; exit 1"):
            res_err = self._call_raw({"project_dir": str(self.repo), "dry_run": True})
        sc_err = res_err["structuredContent"]
        self.assertTrue(sc_err["ok"], sc_err)
        self.assertFalse(sc_err["merged_pr_check"]["checked"])
        self.assertEqual(sc_err["merged_pr_check"]["skipped_reason"], "gh_unavailable_or_error")

        with self._with_fake_gh("printf 'not-valid-json\\n'"):
            res_bad = self._call_raw({"project_dir": str(self.repo), "skip_quality_gate": True})
        sc_bad = res_bad["structuredContent"]
        self.assertTrue(sc_bad["ok"], sc_bad)
        self.assertFalse(sc_bad["merged_pr_check"]["checked"])
        self.assertEqual(sc_bad["merged_pr_check"]["skipped_reason"], "gh_invalid_json")
        self.assertIn("feat/test-push", _git(self.bare, "branch"))


if __name__ == "__main__":
    unittest.main()
