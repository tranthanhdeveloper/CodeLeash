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

from codeleash.cli import build_registry
from codeleash.config import ServerConfig
from codeleash.protocol import MCPServer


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
        from codeleash.quality_gate import QualityGateStore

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

    def test_git_rm_tracked_untracked_cached_dry_run_and_guards(self) -> None:
        # Block flag injection, --force, globs, repo root, and invalid combinations
        bad_flag = self._call(
            "git_rm",
            {"project_dir": str(self.repo), "paths": ["-rf"]},
        )
        self.assertFalse(bad_flag["ok"])
        self.assertIn("blocked", bad_flag["error"].lower())

        bad_force = self._call(
            "git_rm",
            {"project_dir": str(self.repo), "paths": ["app.py"], "force": True},
        )
        self.assertFalse(bad_force["ok"])
        self.assertIn("blocked", bad_force["error"].lower())

        bad_glob = self._call(
            "git_rm",
            {"project_dir": str(self.repo), "paths": ["*.py"]},
        )
        self.assertFalse(bad_glob["ok"])
        self.assertIn("blocked", bad_glob["error"].lower())

        bad_root = self._call(
            "git_rm",
            {"project_dir": str(self.repo), "paths": ["."]},
        )
        self.assertFalse(bad_root["ok"])
        self.assertIn("blocked", bad_root["error"].lower())

        bad_combo = self._call(
            "git_rm",
            {"project_dir": str(self.repo), "paths": ["app.py"], "cached": True, "remove_untracked": True},
        )
        self.assertFalse(bad_combo["ok"])

        # Setup tracked file, tracked directory, and untracked scratch files
        (self.repo / "obsolete.py").write_text("OLD = 1\n", encoding="utf-8")
        (self.repo / "keep_local.py").write_text("LOCAL = 1\n", encoding="utf-8")
        (self.repo / "dirty_tracked.py").write_text("V = 1\n", encoding="utf-8")
        tracked_dir = self.repo / "old_dir"
        tracked_dir.mkdir()
        (tracked_dir / "a.py").write_text("A = 1\n", encoding="utf-8")
        self._git(self.repo, "add", "obsolete.py", "keep_local.py", "dirty_tracked.py", "old_dir")
        self._git(self.repo, "commit", "-m", "add files for git_rm test")

        # Local modification on tracked file must be refused fail-closed (no --force)
        (self.repo / "dirty_tracked.py").write_text("V = 2\n", encoding="utf-8")
        dirty_res = self._call(
            "git_rm",
            {"project_dir": str(self.repo), "paths": ["dirty_tracked.py"]},
        )
        self.assertFalse(dirty_res["ok"])
        self.assertTrue((self.repo / "dirty_tracked.py").is_file())
        self._git(self.repo, "checkout", "--", "dirty_tracked.py")

        # Directory without recursive=True must be blocked
        no_rec = self._call(
            "git_rm",
            {"project_dir": str(self.repo), "paths": ["old_dir"]},
        )
        self.assertFalse(no_rec["ok"])
        self.assertIn("recursive", no_rec["error"].lower())

        # Untracked file blocked unless remove_untracked=True
        (self.repo / "scratch.py").write_text("TMP = 1\n", encoding="utf-8")
        untracked_dir = self.repo / "scratch_dir"
        untracked_dir.mkdir()
        (untracked_dir / "tmp.py").write_text("T = 1\n", encoding="utf-8")

        untracked_blocked = self._call(
            "git_rm",
            {"project_dir": str(self.repo), "paths": ["scratch.py"]},
        )
        self.assertFalse(untracked_blocked["ok"])
        self.assertIn("remove_untracked", untracked_blocked["error"])
        self.assertTrue((self.repo / "scratch.py").is_file())

        # Dry run must not mutate disk or git index
        preview = self._call(
            "git_rm",
            {
                "project_dir": str(self.repo),
                "paths": ["obsolete.py", "scratch.py"],
                "remove_untracked": True,
                "dry_run": True,
            },
        )
        self.assertTrue(preview["ok"], preview)
        self.assertTrue(preview["dry_run"])
        self.assertEqual(preview["tracked_removed"], ["obsolete.py"])
        self.assertEqual(preview["untracked_removed"], ["scratch.py"])
        self.assertTrue((self.repo / "obsolete.py").is_file())
        self.assertTrue((self.repo / "scratch.py").is_file())

        # Cached removal keeps file on disk while untracking from index
        cached_res = self._call(
            "git_rm",
            {"project_dir": str(self.repo), "paths": ["keep_local.py"], "cached": True},
        )
        self.assertTrue(cached_res["ok"], cached_res)
        self.assertTrue((self.repo / "keep_local.py").is_file())
        self.assertEqual(self._git(self.repo, "ls-files", "keep_local.py"), "")

        # Protected descendant (.env) inside untracked dir must block recursive deletion
        secret_dir = self.repo / "secret_dir"
        secret_dir.mkdir()
        (secret_dir / ".env").write_text("SECRET=1\n", encoding="utf-8")
        secret_blocked = self._call(
            "git_rm",
            {
                "project_dir": str(self.repo),
                "paths": ["secret_dir"],
                "recursive": True,
                "remove_untracked": True,
            },
        )
        self.assertFalse(secret_blocked["ok"])
        self.assertTrue((secret_dir / ".env").is_file())
        (secret_dir / ".env").unlink()
        secret_dir.rmdir()

        # Real removal of tracked file, tracked dir, untracked file, and untracked dir (including nested path dedup)
        removed = self._call(
            "git_rm",
            {
                "project_dir": str(self.repo),
                "paths": ["obsolete.py", "old_dir", "scratch.py", "scratch_dir", "scratch_dir/tmp.py"],
                "recursive": True,
                "remove_untracked": True,
            },
        )
        self.assertTrue(removed["ok"], removed)
        self.assertFalse((self.repo / "obsolete.py").exists())
        self.assertFalse((self.repo / "old_dir").exists())
        self.assertFalse((self.repo / "scratch.py").exists())
        self.assertFalse((self.repo / "scratch_dir").exists())
        self.assertGreaterEqual(removed["removed_count"], 4)

        # Commit tracked deletions cleanly on a feature branch
        co = self._call(
            "git_checkout",
            {"project_dir": str(self.repo), "branch": "feat/rm-cleanup", "create": True, "allow_dirty": True},
        )
        self.assertTrue(co["ok"], co)
        committed = self._call(
            "git_commit",
            {
                "project_dir": str(self.repo),
                "files": ["obsolete.py", "old_dir", "keep_local.py"],
                "subject": "chore: remove obsolete files via git_rm",
                "skip_quality_gate": True,
            },
        )
        self.assertTrue(committed["ok"], committed)
        # Only untracked keep_local.py should remain
        self.assertEqual(self._git(self.repo, "status", "--porcelain"), "?? keep_local.py")

    def test_git_restore_unstage_discard_dry_run_and_guards(self) -> None:
        bad_force = self._call("git_restore", {"project_dir": str(self.repo), "paths": ["app.py"], "force": True})
        self.assertFalse(bad_force["ok"])
        self.assertIn("blocked", bad_force["error"].lower())

        bad_root = self._call("git_restore", {"project_dir": str(self.repo), "paths": ["."]})
        self.assertFalse(bad_root["ok"])

        bad_magic = self._call("git_restore", {"project_dir": str(self.repo), "paths": [":(glob)*.py"]})
        self.assertFalse(bad_magic["ok"])

        bad_noop = self._call(
            "git_restore",
            {"project_dir": str(self.repo), "paths": ["app.py"], "staged": False, "worktree": False},
        )
        self.assertFalse(bad_noop["ok"])

        original = (self.repo / "app.py").read_text(encoding="utf-8")
        (self.repo / "app.py").write_text(original + "\n# staged edit\n", encoding="utf-8")
        self._git(self.repo, "add", "app.py")

        # Dry run leaves staged change intact
        preview = self._call(
            "git_restore",
            {"project_dir": str(self.repo), "paths": ["app.py"], "staged": True, "worktree": False, "dry_run": True},
        )
        self.assertTrue(preview["ok"], preview)
        self.assertEqual(preview["affected_count"], 1)
        self.assertIn("app.py", self._git(self.repo, "diff", "--cached", "--name-only"))

        # Unstage only: index clean, worktree edit preserved
        unstaged = self._call(
            "git_restore",
            {"project_dir": str(self.repo), "paths": ["app.py"], "staged": True, "worktree": False},
        )
        self.assertTrue(unstaged["ok"], unstaged)
        self.assertEqual(self._git(self.repo, "diff", "--cached", "--name-only"), "")
        self.assertIn("# staged edit", (self.repo / "app.py").read_text(encoding="utf-8"))

        # Restore worktree: discards uncommitted edit cleanly
        restored = self._call(
            "git_restore",
            {"project_dir": str(self.repo), "paths": ["app.py"], "staged": False, "worktree": True},
        )
        self.assertTrue(restored["ok"], restored)
        self.assertEqual((self.repo / "app.py").read_text(encoding="utf-8"), original)

    def test_git_stash_lifecycle_and_guards(self) -> None:
        bad_clear = self._call("git_stash", {"project_dir": str(self.repo), "action": "clear"})
        self.assertFalse(bad_clear["ok"])
        self.assertIn("blocked", bad_clear["error"].lower())

        bad_all = self._call("git_stash", {"project_dir": str(self.repo), "action": "push", "all": True})
        self.assertFalse(bad_all["ok"])

        bad_drop = self._call("git_stash", {"project_dir": str(self.repo), "action": "drop"})
        self.assertFalse(bad_drop["ok"])

        bad_ref = self._call("git_stash", {"project_dir": str(self.repo), "action": "drop", "stash_ref": "--all"})
        self.assertFalse(bad_ref["ok"])

        original = (self.repo / "app.py").read_text(encoding="utf-8")
        (self.repo / "app.py").write_text(original + "\n# wip stash\n", encoding="utf-8")
        (self.repo / "wip_note.txt").write_text("draft\n", encoding="utf-8")

        pushed = self._call(
            "git_stash",
            {
                "project_dir": str(self.repo),
                "action": "push",
                "message": "wip before checkout",
                "include_untracked": True,
            },
        )
        self.assertTrue(pushed["ok"], pushed)
        self.assertEqual(self._git(self.repo, "status", "--porcelain"), "")

        listed = self._call("git_stash", {"project_dir": str(self.repo), "action": "list"})
        self.assertTrue(listed["ok"], listed)
        self.assertEqual(listed["count"], 1)
        self.assertEqual(listed["stashes"][0]["ref"], "stash@{0}")

        shown = self._call("git_stash", {"project_dir": str(self.repo), "action": "show", "stat_only": True})
        self.assertTrue(shown["ok"], shown)
        self.assertIn("app.py", shown["stdout"])

        popped = self._call("git_stash", {"project_dir": str(self.repo), "action": "pop", "stash_ref": "stash@{0}"})
        self.assertTrue(popped["ok"], popped)
        self.assertIn("# wip stash", (self.repo / "app.py").read_text(encoding="utf-8"))
        self.assertTrue((self.repo / "wip_note.txt").is_file())

    def test_git_fetch_branch_and_show(self) -> None:
        # git_fetch guards
        bad_remote = self._call("git_fetch", {"project_dir": str(self.repo), "remote": "https://evil.example/r.git"})
        self.assertFalse(bad_remote["ok"])
        bad_force = self._call("git_fetch", {"project_dir": str(self.repo), "force": True})
        self.assertFalse(bad_force["ok"])

        # Push a new commit to bare remote via a second clone and fetch it
        clone2 = self.root / "clone2"
        self._git(self.root, "clone", str(self.bare), str(clone2))
        self._git(clone2, "config", "user.email", "test@example.com")
        self._git(clone2, "config", "user.name", "Test")
        (clone2 / "fetched.py").write_text("FETCHED = 1\n", encoding="utf-8")
        self._git(clone2, "add", "fetched.py")
        self._git(clone2, "commit", "-m", "remote commit for fetch")
        self._git(clone2, "push", "origin", "main")

        fetched = self._call("git_fetch", {"project_dir": str(self.repo), "remote": "origin", "prune": True})
        self.assertTrue(fetched["ok"], fetched)

        # git_show: single commit + range diff + guards
        bad_ref = self._call("git_show", {"project_dir": str(self.repo), "ref": "--exec=evil"})
        self.assertFalse(bad_ref["ok"])

        shown_range = self._call(
            "git_show",
            {"project_dir": str(self.repo), "ref": "HEAD..origin/main", "stat_only": True},
        )
        self.assertTrue(shown_range["ok"], shown_range)
        self.assertTrue(shown_range["is_range"])
        self.assertIn("fetched.py", shown_range["output"])

        shown_commit = self._call(
            "git_show",
            {"project_dir": str(self.repo), "ref": "origin/main", "file_path": "fetched.py"},
        )
        self.assertTrue(shown_commit["ok"], shown_commit)
        self.assertIn("FETCHED = 1", shown_commit["output"])

        # git_branch: list, rename, delete, and protected guards
        bad_del_main = self._call("git_branch", {"project_dir": str(self.repo), "action": "delete", "branch": "main"})
        self.assertFalse(bad_del_main["ok"])
        bad_ren_main = self._call(
            "git_branch",
            {"project_dir": str(self.repo), "action": "rename", "branch": "main", "new_name": "other"},
        )
        self.assertFalse(bad_ren_main["ok"])

        co = self._call("git_checkout", {"project_dir": str(self.repo), "branch": "feat/temp-one", "create": True})
        self.assertTrue(co["ok"], co)

        # Cannot delete currently checked-out branch
        del_cur = self._call("git_branch", {"project_dir": str(self.repo), "action": "delete", "branch": "feat/temp-one"})
        self.assertFalse(del_cur["ok"])

        renamed = self._call(
            "git_branch",
            {"project_dir": str(self.repo), "action": "rename", "new_name": "feat/temp-two"},
        )
        self.assertTrue(renamed["ok"], renamed)
        self.assertEqual(renamed["old_name"], "feat/temp-one")
        self.assertEqual(renamed["new_name"], "feat/temp-two")

        listed = self._call("git_branch", {"project_dir": str(self.repo), "action": "list"})
        self.assertTrue(listed["ok"], listed)
        names = [b["name"] for b in listed["branches"]]
        self.assertIn("feat/temp-two", names)

        self._call("git_checkout", {"project_dir": str(self.repo), "branch": "main"})
        deleted = self._call("git_branch", {"project_dir": str(self.repo), "action": "delete", "branch": "feat/temp-two"})
        self.assertTrue(deleted["ok"], deleted)

    def test_non_git_root_git_init_and_unborn_head_workflow(self) -> None:
        fresh = self.root / "fresh_project"
        fresh.mkdir(parents=True, exist_ok=True)
        nested = self.repo / "nested_sub"
        nested.mkdir(parents=True, exist_ok=True)

        fresh_cfg = ServerConfig(
            allowed_roots=[str(fresh), str(self.repo)],
            audit_log_path=self.state_dir / "audit_fresh.jsonl",
            agent_mode="off",
        )
        fresh_out = io.StringIO()
        fresh_server = MCPServer(fresh_cfg, self.registry, stdout=fresh_out)
        try:
            def call_fresh(name: str, arguments: dict) -> dict:
                fresh_out.seek(0)
                fresh_out.truncate(0)
                fresh_server.handle_message(
                    {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": arguments}},
                    threaded=False,
                )
                return json.loads(fresh_out.getvalue().strip())["result"]["structuredContent"]

            # 1. Non-git approved root: apply_patch & apply_batch_patch succeed without RuntimeError
            p1 = call_fresh(
                "apply_patch",
                {
                    "project_dir": str(fresh),
                    "file_path": "hello.py",
                    "create_content": "def hello() -> str:\n    return 'hi'\n",
                },
            )
            self.assertTrue(p1["ok"], p1)
            self.assertEqual((fresh / "hello.py").read_text(encoding="utf-8"), "def hello() -> str:\n    return 'hi'\n")

            b1 = call_fresh(
                "apply_batch_patch",
                {
                    "project_dir": str(fresh),
                    "files": [
                        {"file_path": "a.py", "create_content": "VAL_A = 1\n"},
                        {"file_path": "b.py", "create_content": "VAL_B = 2\n"},
                    ],
                },
            )
            self.assertTrue(b1["ok"], b1)
            self.assertEqual((fresh / "a.py").read_text(encoding="utf-8"), "VAL_A = 1\n")
            self.assertEqual((fresh / "b.py").read_text(encoding="utf-8"), "VAL_B = 2\n")

            # git_commit must still fail cleanly on a non-git root
            non_git_commit = call_fresh(
                "git_commit",
                {
                    "project_dir": str(fresh),
                    "files": ["hello.py"],
                    "subject": "chore: should fail",
                    "allow_protected_branch": True,
                    "skip_quality_gate": True,
                },
            )
            self.assertFalse(non_git_commit["ok"])
            self.assertIn("not a git repository", non_git_commit["error"].lower())

            # 2. git_init guards: forbidden flags, invalid branch names, and nested repo inside existing git repo
            bad_opt = call_fresh("git_init", {"project_dir": str(fresh), "bare": True})
            self.assertFalse(bad_opt["ok"])
            self.assertIn("blocked", bad_opt["error"].lower())

            bad_branch = call_fresh("git_init", {"project_dir": str(fresh), "initial_branch": "--bad"})
            self.assertFalse(bad_branch["ok"])

            non_str_branch = call_fresh("git_init", {"project_dir": str(fresh), "initial_branch": 123})
            self.assertFalse(non_str_branch["ok"])

            nested_res = call_fresh("git_init", {"project_dir": str(nested)})
            self.assertFalse(nested_res["ok"])
            self.assertIn("nested", nested_res["error"].lower())
            self.assertFalse((nested / ".git").exists())

            # 3. git_init creates a real .git repo with initial_branch='main' and is idempotent
            init_res = call_fresh("git_init", {"project_dir": str(fresh), "initial_branch": "main"})
            self.assertTrue(init_res["ok"], init_res)
            self.assertFalse(init_res["already_initialized"])
            self.assertEqual(init_res["branch"], "main")
            self.assertTrue((fresh / ".git").is_dir())

            init_again = call_fresh("git_init", {"project_dir": str(fresh), "initial_branch": "main"})
            self.assertTrue(init_again["ok"], init_again)
            self.assertTrue(init_again["already_initialized"])
            self.assertEqual(init_again["branch"], "main")

            # 4. Unborn HEAD (0 commits): apply_patch, apply_batch_patch, real Quality Gate, and initial git_commit
            p2 = call_fresh(
                "apply_patch",
                {
                    "project_dir": str(fresh),
                    "file_path": "hello.py",
                    "edits": [{"old_text": "'hi'", "new_text": "'hello world'"}],
                },
            )
            self.assertTrue(p2["ok"], p2)
            self.assertIn("'hello world'", (fresh / "hello.py").read_text(encoding="utf-8"))

            b2 = call_fresh(
                "apply_batch_patch",
                {
                    "project_dir": str(fresh),
                    "files": [
                        {"file_path": "a.py", "edits": [{"old_text": "VAL_A = 1", "new_text": "VAL_A = 10"}]},
                        {"file_path": "c.py", "create_content": "VAL_C = 3\n"},
                        {"file_path": ".gitignore", "create_content": "__pycache__/\n"},
                    ],
                },
            )
            self.assertTrue(b2["ok"], b2)
            self.assertEqual((fresh / "a.py").read_text(encoding="utf-8"), "VAL_A = 10\n")
            self.assertEqual((fresh / "c.py").read_text(encoding="utf-8"), "VAL_C = 3\n")

            self._git(fresh, "config", "user.email", "dev@example.com")
            self._git(fresh, "config", "user.name", "CodeLeash Dev")

            # Quality Gate blocks unborn-HEAD commit before verification
            blocked_commit = call_fresh(
                "git_commit",
                {
                    "project_dir": str(fresh),
                    "files": ["hello.py", "a.py", "b.py", "c.py"],
                    "subject": "chore: initial commit",
                    "allow_protected_branch": True,
                },
            )
            self.assertFalse(blocked_commit["ok"])
            self.assertTrue(blocked_commit.get("quality_gate_blocked"), blocked_commit)

            # Stamp unborn-HEAD fingerprint with real compliance + verification, then commit WITHOUT skip_quality_gate
            comp = call_fresh("check_compliance", {"project_dir": str(fresh)})
            self.assertTrue(comp["ok"], comp)
            ver = call_fresh(
                "run_verify",
                {
                    "project_dir": str(fresh),
                    "binary": "python3",
                    "args": ["-m", "py_compile", "hello.py", "a.py", "b.py", "c.py"],
                },
            )
            self.assertTrue(ver["ok"], ver)

            commit_res = call_fresh(
                "git_commit",
                {
                    "project_dir": str(fresh),
                    "files": ["hello.py", "a.py", "b.py", "c.py", ".gitignore"],
                    "subject": "chore: initial commit",
                    "allow_protected_branch": True,
                },
            )
            self.assertTrue(commit_res["ok"], commit_res)
            self.assertEqual(commit_res["branch"], "main")
            self.assertEqual(self._git(fresh, "rev-parse", "HEAD"), commit_res["sha"])
            self.assertEqual(self._git(fresh, "status", "--porcelain"), "")
            self.assertEqual(self._git(fresh, "log", "-1", "--pretty=%s"), "chore: initial commit")
            committed_files = set(self._git(fresh, "show", "--name-only", "--pretty=", "HEAD").splitlines())
            self.assertEqual(committed_files, {"hello.py", "a.py", "b.py", "c.py", ".gitignore"})
        finally:
            fresh_server.shutdown()


if __name__ == "__main__":
    unittest.main()
