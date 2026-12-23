"""Unit tests for safe git_checkout, git_pull (--ff-only), and scoped git_commit tools."""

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


class TestSafeGitWorkflow(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(os.path.realpath(self.tmp.name))
        self.state_dir = self.root / "_state"
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.bare = self.root / "remote.git"
        self.repo = self.root / "repo"
        self.peer = self.root / "peer"

        self._git(self.root, "init", "--bare", str(self.bare))
        self._git(self.bare, "symbolic-ref", "HEAD", "refs/heads/main")
        self.repo.mkdir()
        self._git(self.repo, "init", "-b", "main")
        self._git(self.repo, "config", "user.email", "dev@example.com")
        self._git(self.repo, "config", "user.name", "CodeLeash Dev")
        (self.repo / "app.py").write_text("def greet() -> str:\n    return 'hello'\n", encoding="utf-8")
        (self.repo / "test_app.py").write_text(
            "import unittest\nfrom app import greet\n\n"
            "class T(unittest.TestCase):\n"
            "    def test_greet(self):\n"
            "        self.assertEqual(greet(), 'hello')\n",
            encoding="utf-8",
        )
        self._git(self.repo, "add", "app.py", "test_app.py")
        self._git(self.repo, "commit", "-m", "initial commit")
        self._git(self.repo, "remote", "add", "origin", str(self.bare))
        self._git(self.repo, "push", "-u", "origin", "main")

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

    def _git(self, cwd: Path, *args: str) -> str:
        res = subprocess.run(
            ["git", *args],
            cwd=str(cwd),
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        return res.stdout.strip()

    def _call(self, name: str, arguments: dict) -> dict:
        self.out.seek(0)
        self.out.truncate(0)
        self.server.handle_message(
            {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": arguments}},
            threaded=False,
        )
        return json.loads(self.out.getvalue().strip())["result"]["structuredContent"]

    def test_git_checkout_create_switch_dirty_guard_and_flag_injection(self) -> None:
        # Block flag injection and --force
        bad_flag = self._call("git_checkout", {"project_dir": str(self.repo), "branch": "--force"})
        self.assertFalse(bad_flag["ok"])
        self.assertIn("blocked", bad_flag["error"].lower())

        bad_opt = self._call("git_checkout", {"project_dir": str(self.repo), "branch": "feat/x", "force": True})
        self.assertFalse(bad_opt["ok"])
        self.assertIn("blocked", bad_opt["error"].lower())

        # Create a feature branch cleanly
        created = self._call("git_checkout", {"project_dir": str(self.repo), "branch": "feat/demo", "create": True})
        self.assertTrue(created["ok"])
        self.assertEqual(created["previous_branch"], "main")
        self.assertEqual(created["branch"], "feat/demo")
        self.assertTrue(created["created"])

        # Dirty working tree blocks switching back to main unless allow_dirty=True
        (self.repo / "app.py").write_text("def greet() -> str:\n    return 'dirty'\n", encoding="utf-8")
        blocked = self._call("git_checkout", {"project_dir": str(self.repo), "branch": "main"})
        self.assertFalse(blocked["ok"])
        self.assertTrue(blocked.get("dirty_worktree"))

        # Creating a new branch from current HEAD safely carries dirty edits
        carried = self._call("git_checkout", {"project_dir": str(self.repo), "branch": "feat/carry", "create": True})
        self.assertTrue(carried["ok"])
        self.assertEqual(carried["branch"], "feat/carry")

    def test_git_pull_ff_only_from_bare_remote_and_dirty_guard(self) -> None:
        # Clone a peer repo, commit, and push to bare origin/main
        self._git(self.root, "clone", "-b", "main", str(self.bare), str(self.peer))
        self._git(self.peer, "config", "user.email", "peer@example.com")
        self._git(self.peer, "config", "user.name", "Peer Dev")
        (self.peer / "notes.txt").write_text("remote update\n", encoding="utf-8")
        self._git(self.peer, "add", "notes.txt")
        self._git(self.peer, "commit", "-m", "remote commit")
        self._git(self.peer, "push", "origin", "main")

        # Raw URL remote is blocked
        bad_remote = self._call("git_pull", {"project_dir": str(self.repo), "remote": str(self.bare)})
        self.assertFalse(bad_remote["ok"])
        self.assertIn("remote", bad_remote["error"].lower())

        # Dirty worktree blocks git_pull
        (self.repo / "untracked.txt").write_text("wip\n", encoding="utf-8")
        dirty_res = self._call("git_pull", {"project_dir": str(self.repo), "remote": "origin", "branch": "main"})
        self.assertFalse(dirty_res["ok"])
        self.assertTrue(dirty_res.get("dirty_worktree"))
        (self.repo / "untracked.txt").unlink()

        # Clean fast-forward pull succeeds
        pulled = self._call("git_pull", {"project_dir": str(self.repo), "remote": "origin", "branch": "main"})
        self.assertTrue(pulled["ok"])
        self.assertTrue(pulled["ff_only"])
        self.assertTrue(pulled["updated"])
        self.assertNotEqual(pulled["head_before"], pulled["head_after"])
        self.assertTrue((self.repo / "notes.txt").is_file())

    def test_git_commit_scoped_files_quality_gate_index_hygiene_and_hooks(self) -> None:
        # Direct commit to main is blocked by default
        (self.repo / "app.py").write_text("def greet() -> str:\n    return 'hi'\n", encoding="utf-8")
        blocked_main = self._call(
            "git_commit",
            {"project_dir": str(self.repo), "files": ["app.py"], "subject": "feat: update greet", "skip_quality_gate": True},
        )
        self.assertFalse(blocked_main["ok"])
        self.assertIn("protected branch", blocked_main["error"].lower())

        # Create feature branch carrying the edit
        co = self._call("git_checkout", {"project_dir": str(self.repo), "branch": "feat/commit-test", "create": True})
        self.assertTrue(co["ok"])

        # Block wildcards, '.', .env, and forbidden flags
        for bad_args in (
            {"project_dir": str(self.repo), "files": ["."], "subject": "bad"},
            {"project_dir": str(self.repo), "files": ["*.py"], "subject": "bad"},
            {"project_dir": str(self.repo), "files": [".env"], "subject": "bad"},
            {"project_dir": str(self.repo), "files": ["app.py"], "subject": "bad", "no_verify": True},
            {"project_dir": str(self.repo), "files": ["app.py"], "subject": "bad", "amend": True},
        ):
            res = self._call("git_commit", bad_args)
            self.assertFalse(res["ok"], f"Expected failure for {bad_args}")

        # Stateful Quality Gate blocks commit until compliance + verify pass
        gate_blocked = self._call(
            "git_commit",
            {"project_dir": str(self.repo), "files": ["app.py"], "subject": "feat: update greet"},
        )
        self.assertFalse(gate_blocked["ok"])
        self.assertTrue(gate_blocked.get("quality_gate_blocked"))

        # Index hygiene: unrelated pre-staged file blocks scoped commit
        (self.repo / "other.txt").write_text("unrelated\n", encoding="utf-8")
        self._git(self.repo, "add", "other.txt")
        hygiene_blocked = self._call(
            "git_commit",
            {"project_dir": str(self.repo), "files": ["app.py"], "subject": "feat: update greet", "skip_quality_gate": True},
        )
        self.assertFalse(hygiene_blocked["ok"])
        self.assertIn("other.txt", hygiene_blocked.get("already_staged_other_files", []))
        self._git(self.repo, "reset", "HEAD", "other.txt")

        # Update test so verification passes, then run check_compliance + run_verify
        (self.repo / "test_app.py").write_text(
            "import unittest\nfrom app import greet\n\n"
            "class T(unittest.TestCase):\n"
            "    def test_greet(self):\n"
            "        self.assertEqual(greet(), 'hi')\n",
            encoding="utf-8",
        )
        comp = self._call("check_compliance", {"project_dir": str(self.repo), "files": ["app.py", "test_app.py"]})
        self.assertTrue(comp["ok"])
        ver = self._call("run_verify", {"project_dir": str(self.repo), "binary": "python3", "args": ["-m", "unittest", "test_app.py"]})
        self.assertTrue(ver["ok"])

        # Install a failing pre-commit hook to prove git_commit NEVER bypasses hooks
        hook = self.repo / ".git" / "hooks" / "pre-commit"
        hook.write_text("#!/bin/sh\necho 'hook blocked' >&2\nexit 1\n", encoding="utf-8")
        hook.chmod(hook.stat().st_mode | stat.S_IEXEC)
        hook_blocked = self._call(
            "git_commit",
            {"project_dir": str(self.repo), "files": ["app.py", "test_app.py"], "subject": "feat: update greet"},
        )
        self.assertFalse(hook_blocked["ok"])
        self.assertIn("hook blocked", hook_blocked.get("stderr", ""))
        hook.unlink()
        self._git(self.repo, "reset", "HEAD")

        # Re-stamp quality gate after resetting index and commit ONLY app.py + test_app.py (leaving other.txt untouched)
        self.assertTrue(self._call("check_compliance", {"project_dir": str(self.repo), "files": ["app.py", "test_app.py"]})["ok"])
        self.assertTrue(self._call("run_verify", {"project_dir": str(self.repo), "binary": "python3", "args": ["-m", "unittest", "test_app.py"]})["ok"])
        committed = self._call(
            "git_commit",
            {
                "project_dir": str(self.repo),
                "files": ["app.py", "test_app.py"],
                "subject": "feat: update greet to hi",
                "body": "Scoped commit test body.",
                "trailers": ["Reviewed-by: CodeLeash"],
            },
        )
        self.assertTrue(committed["ok"], committed)
        self.assertEqual(committed["branch"], "feat/commit-test")
        self.assertEqual(len(committed["short_sha"]), 7)
        self.assertEqual(committed["files_committed"], ["app.py", "test_app.py"])
        # other.txt remains untracked and was NOT bundled into the commit
        status_after = self._git(self.repo, "status", "--porcelain")
        self.assertIn("?? other.txt", status_after)
        msg = self._git(self.repo, "log", "-1", "--pretty=%B")
        self.assertIn("feat: update greet to hi", msg)
        self.assertIn("Reviewed-by: CodeLeash", msg)

        # Quality Gate stamps must be carried forward across git_commit so git_push works WITHOUT skip_quality_gate=True
        self.assertTrue(committed["quality_gate"]["ready_to_push"])
        self.assertGreaterEqual(committed["quality_gate_stamps_carried"], 2)
        pushed = self._call("git_push", {"project_dir": str(self.repo), "set_upstream": True})
        self.assertTrue(pushed["ok"], pushed)

        # Editing a file AFTER commit must invalidate the carried-forward Quality Gate stamps again
        (self.repo / "app.py").write_text("def greet():\n    return 'bye'\n", encoding="utf-8")
        stale_push = self._call("git_push", {"project_dir": str(self.repo)})
        self.assertFalse(stale_push["ok"])
        self.assertTrue(stale_push.get("quality_gate_blocked"))

    def test_quality_gate_carry_forward_skips_failed_stamps_and_skip_gate_commit(self) -> None:
        from local_dev_mcp.quality_gate import QualityGateStore

        # Unit-level check on QualityGateStore.carry_forward: never carries failed stamps or no-op fingerprints
        store = QualityGateStore(state_dir=self.state_dir)
        store.record(project_dir=str(self.repo), kind="compliance", fingerprint="fp_a", passed=False, detail="err=1")
        store.record(project_dir=str(self.repo), kind="verify", fingerprint="fp_a", passed=True, detail="ok")
        self.assertEqual(store.carry_forward(project_dir=str(self.repo), from_fingerprint="fp_a", to_fingerprint="fp_a"), 0)
        self.assertEqual(store.carry_forward(project_dir=str(self.repo), from_fingerprint="", to_fingerprint="fp_b"), 0)
        carried = store.carry_forward(project_dir=str(self.repo), from_fingerprint="fp_a", to_fingerprint="fp_b")
        self.assertEqual(carried, 1)
        checked = store.check(str(self.repo), "fp_b")
        self.assertFalse(checked["compliance_verified"])
        self.assertTrue(checked["tests_verified"])
        self.assertFalse(checked["ready_to_push"])

        # End-to-end check: git_commit(skip_quality_gate=True) without verified stamps must NOT fabricate ready_to_push
        co = self._call("git_checkout", {"project_dir": str(self.repo), "branch": "feat/skip-gate", "create": True})
        self.assertTrue(co["ok"], co)
        (self.repo / "app.py").write_text("def greet():\n    return 'unverified'\n", encoding="utf-8")
        committed = self._call(
            "git_commit",
            {
                "project_dir": str(self.repo),
                "files": ["app.py"],
                "subject": "chore: unverified commit",
                "skip_quality_gate": True,
            },
        )
        self.assertTrue(committed["ok"], committed)
        self.assertEqual(committed["quality_gate_stamps_carried"], 0)
        self.assertFalse(committed["quality_gate"]["ready_to_push"])

    def test_git_mv_file_directory_dry_run_and_guards(self) -> None:
        # Block flag injection, --force, and overwrite of existing target
        bad_flag = self._call(
            "git_mv",
            {"project_dir": str(self.repo), "source": "--force", "destination": "moved.py"},
        )
        self.assertFalse(bad_flag["ok"])
        self.assertIn("blocked", bad_flag["error"].lower())

        bad_force = self._call(
            "git_mv",
            {"project_dir": str(self.repo), "source": "app.py", "destination": "moved.py", "force": True},
        )
        self.assertFalse(bad_force["ok"])
        self.assertIn("blocked", bad_force["error"].lower())

        overwrite_err = self._call(
            "git_mv",
            {"project_dir": str(self.repo), "source": "app.py", "destination": "test_app.py"},
        )
        self.assertFalse(overwrite_err["ok"])
        self.assertIn("already exists", overwrite_err["error"].lower())

        # Create tracked package dir to test directory rename
        pkg = self.repo / "src" / "old_pkg"
        pkg.mkdir(parents=True)
        (pkg / "__init__.py").write_text("VALUE = 1\n", encoding="utf-8")
        (pkg / "mod.py").write_text("def x() -> int:\n    return 1\n", encoding="utf-8")
        self._git(self.repo, "add", "src/old_pkg")
        self._git(self.repo, "commit", "-m", "add old_pkg")

        # Dry run must not mutate disk
        preview = self._call(
            "git_mv",
            {
                "project_dir": str(self.repo),
                "source": "src/old_pkg",
                "destination": "src/new_pkg",
                "dry_run": True,
            },
        )
        self.assertTrue(preview["ok"], preview)
        self.assertTrue(preview["dry_run"])
        self.assertTrue((self.repo / "src" / "old_pkg" / "mod.py").is_file())
        self.assertFalse((self.repo / "src" / "new_pkg").exists())

        # Real move preserves git tracking and commits cleanly
        moved = self._call(
            "git_mv",
            {
                "project_dir": str(self.repo),
                "source": "src/old_pkg",
                "destination": "src/new_pkg",
            },
        )
        self.assertTrue(moved["ok"], moved)
        self.assertGreaterEqual(moved["moved_count"], 2)
        self.assertFalse((self.repo / "src" / "old_pkg").exists())
        self.assertTrue((self.repo / "src" / "new_pkg" / "mod.py").is_file())

        co = self._call("git_checkout", {"project_dir": str(self.repo), "branch": "feat/rename-pkg", "create": True})
        self.assertTrue(co["ok"], co)
        committed = self._call(
            "git_commit",
            {
                "project_dir": str(self.repo),
                "files": ["src/old_pkg", "src/new_pkg"],
                "subject": "refactor: rename old_pkg to new_pkg",
                "skip_quality_gate": True,
            },
        )
        self.assertTrue(committed["ok"], committed)
        self.assertEqual(self._git(self.repo, "status", "--porcelain"), "")


if __name__ == "__main__":
    unittest.main()
