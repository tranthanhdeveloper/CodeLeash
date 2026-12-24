"""Unit tests for guarded Git Worktree parallel-isolation tools and git://worktrees resource."""

from __future__ import annotations

import io
import json
import os
import shutil
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

from codeleash.cli import build_registry
from codeleash.config import ServerConfig
from codeleash.protocol import MCPServer


def _git(cwd: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        text=True,
        capture_output=True,
        check=True,
    )


class TestGitWorktrees(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(os.path.realpath(self.tmp.name))
        self.repo = self.root / "demo-app"
        self.repo.mkdir(parents=True, exist_ok=True)
        _git(self.repo, "init", "-b", "main")
        _git(self.repo, "config", "user.email", "dev@example.com")
        _git(self.repo, "config", "user.name", "Dev User")
        (self.repo / "app.py").write_text("def greet():\n    return 'hello'\n", encoding="utf-8")
        _git(self.repo, "add", "app.py")
        _git(self.repo, "commit", "-m", "initial commit")

        self.cfg = ServerConfig(
            allowed_roots=[str(self.root)],
            audit_log_path=self.root / ".state" / "audit.jsonl",
            agent_mode="off",
        )
        self.registry = build_registry()
        self.out = io.StringIO()
        self.server = MCPServer(self.cfg, self.registry, stdout=self.out)

    def tearDown(self) -> None:
        self.server.shutdown()
        self.tmp.cleanup()

    def _call_raw(self, name: str, arguments: dict) -> dict:
        self.out.seek(0)
        self.out.truncate(0)
        self.server.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": name, "arguments": arguments},
            },
            threaded=False,
        )
        return json.loads(self.out.getvalue().strip())["result"]

    def _call(self, name: str, arguments: dict) -> dict:
        res = self._call_raw(name, arguments)
        return res.get("structuredContent", {})

    def test_parallel_worktrees_lifecycle_isolation_and_resource(self) -> None:
        # 1. Create first worktree from main repo
        wt1 = self._call(
            "git_worktree_create",
            {"project_dir": str(self.repo), "name": "feat-auth", "branch": "feat/auth"},
        )
        self.assertTrue(wt1["ok"])
        wt1_path = Path(wt1["worktree_path"])
        self.assertTrue(wt1_path.is_dir())
        self.assertEqual(wt1["branch"], "feat/auth")
        self.assertEqual(wt1["slot"], 1)
        self.assertTrue(wt1["local_exclude_updated"])
        self.assertEqual(wt1["suggested_compose_project"], "demo-app-wt-1")

        # Main repo must remain completely clean (local .git/info/exclude used, not tracked .gitignore)
        st = _git(self.repo, "status", "--porcelain").stdout.strip()
        self.assertEqual(st, "")

        # 2. Create second worktree FROM INSIDE wt1 -> must place under <main_repo>/.worktrees, NOT nested
        wt2 = self._call(
            "git_worktree_create",
            {"project_dir": str(wt1_path), "name": "fix-timeout"},
        )
        self.assertTrue(wt2["ok"])
        wt2_path = Path(wt2["worktree_path"])
        self.assertEqual(wt2_path.parent, self.repo / ".worktrees")
        self.assertEqual(wt2["branch"], "wt/fix-timeout")
        self.assertEqual(wt2["slot"], 2)

        # 3. Edit & commit inside wt1 while main repo stays clean and isolated
        patched = self._call(
            "apply_patch",
            {
                "project_dir": str(wt1_path),
                "file_path": "auth.py",
                "create_content": "def verify_token(tok: str) -> bool:\n    return bool(tok)\n",
            },
        )
        self.assertTrue(patched["ok"])
        self.assertFalse((self.repo / "auth.py").exists())

        # find_files & grep_code in main repo must ignore .worktrees/
        found = self._call("find_files", {"project_dir": str(self.repo), "pattern": "auth.py"})
        self.assertEqual(found["files"], [])
        grepped = self._call("grep_code", {"project_dir": str(self.repo), "query": "verify_token"})
        self.assertEqual(grepped["match_count"], 0)

        # 4. List worktrees & verify dirty detection
        listed = self._call("git_worktree_list", {"project_dir": str(self.repo)})
        self.assertTrue(listed["ok"])
        self.assertEqual(listed["count"], 3)
        by_name = {w["name"]: w for w in listed["worktrees"]}
        self.assertTrue(by_name["feat-auth"]["is_dirty"])
        self.assertFalse(by_name["fix-timeout"]["is_dirty"])
        self.assertTrue(by_name["demo-app"]["is_main"])

        # 5. Live MCP resource git://worktrees returns snapshot
        self.out.seek(0)
        self.out.truncate(0)
        self.server.handle_message(
            {"jsonrpc": "2.0", "id": 2, "method": "resources/read", "params": {"uri": "git://worktrees"}},
            threaded=False,
        )
        res_payload = json.loads(json.loads(self.out.getvalue().strip())["result"]["contents"][0]["text"])
        self.assertIn("repos", res_payload)

        # 6. Dirty worktree removal is blocked fail-closed unless force=true
        rm_blocked = self._call(
            "git_worktree_remove",
            {"project_dir": str(self.repo), "target": "feat-auth"},
        )
        self.assertFalse(rm_blocked["ok"])
        self.assertTrue(rm_blocked["blocked"])

        # Commit inside wt1, then verify unmerged_commits reported and safe branch delete refuses unmerged
        self.assertTrue(self._call("check_compliance", {"project_dir": str(wt1_path), "files": ["auth.py"]})["ok"])
        committed = self._call(
            "git_commit",
            {
                "project_dir": str(wt1_path),
                "files": ["auth.py"],
                "subject": "feat: add auth helper",
                "skip_quality_gate": True,
            },
        )
        self.assertTrue(committed["ok"])

        dry_rm = self._call(
            "git_worktree_remove",
            {"project_dir": str(self.repo), "target": "feat-auth", "delete_branch": True, "dry_run": True},
        )
        self.assertTrue(dry_rm["ok"])
        self.assertEqual(dry_rm["unmerged_commits"], 1)

        # Remove worktree with safe delete_branch=True -> worktree removed, unmerged branch preserved safely
        rm_ok = self._call(
            "git_worktree_remove",
            {"project_dir": str(self.repo), "target": "feat-auth", "delete_branch": True},
        )
        self.assertTrue(rm_ok["ok"])
        self.assertFalse(rm_ok["branch_deleted"])
        self.assertIsNotNone(rm_ok["branch_delete_error"])
        self.assertFalse(wt1_path.exists())

        # Remove clean merged worktree wt2 with delete_branch=True -> both worktree and branch deleted
        rm_wt2 = self._call(
            "git_worktree_remove",
            {"project_dir": str(self.repo), "target": "fix-timeout", "delete_branch": True},
        )
        self.assertTrue(rm_wt2["ok"])
        self.assertTrue(rm_wt2["branch_deleted"])

    def test_worktreeinclude_copies_gitignored_files_safely(self) -> None:
        (self.repo / ".gitignore").write_text(".env.local\nconfig/local.json\n", encoding="utf-8")
        (self.repo / ".worktreeinclude").write_text(".env.local\nconfig/local.json\n", encoding="utf-8")
        (self.repo / ".env.local").write_text("PORT=3001\n", encoding="utf-8")
        (self.repo / "config").mkdir(exist_ok=True)
        (self.repo / "config" / "local.json").write_text('{"mode": "dev"}\n', encoding="utf-8")

        wt = self._call("git_worktree_create", {"project_dir": str(self.repo), "name": "with-env"})
        self.assertTrue(wt["ok"])
        self.assertIn(".env.local", wt["copied_files"])
        self.assertIn("config/local.json", wt["copied_files"])
        wt_path = Path(wt["worktree_path"])
        self.assertEqual((wt_path / ".env.local").read_text(encoding="utf-8"), "PORT=3001\n")
        self.assertEqual((wt_path / "config" / "local.json").read_text(encoding="utf-8"), '{"mode": "dev"}\n')

    def test_security_guards_cve_2026_55607_and_prune(self) -> None:
        # Reserved names, path traversal, leading dashes, and protected branch must be rejected
        for bad_name in (".git", "..", ".worktrees", "../escape", "a/b", "-flag"):
            res = self._call_raw("git_worktree_create", {"project_dir": str(self.repo), "name": bad_name})
            self.assertTrue(res.get("isError"), f"Expected error for bad worktree name: {bad_name}")

        prot = self._call_raw(
            "git_worktree_create",
            {"project_dir": str(self.repo), "name": "bad-main", "branch": "main"},
        )
        self.assertTrue(prot.get("isError"))

        # Main worktree removal must be refused
        rm_main = self._call_raw(
            "git_worktree_remove",
            {"project_dir": str(self.repo), "target": str(self.repo)},
        )
        self.assertTrue(rm_main.get("isError"))

        # Symlinked .worktrees directory must be refused
        outside = self.root / "outside_dir"
        outside.mkdir()
        os.symlink(str(outside), str(self.repo / ".worktrees"))
        sym_res = self._call_raw(
            "git_worktree_create",
            {"project_dir": str(self.repo), "name": "sym-escape"},
        )
        self.assertTrue(sym_res.get("isError"))
        os.unlink(str(self.repo / ".worktrees"))

        # Create a worktree, delete its directory manually, then prune stale metadata
        wt = self._call("git_worktree_create", {"project_dir": str(self.repo), "name": "stale-one"})
        self.assertTrue(wt["ok"])
        shutil.rmtree(wt["worktree_path"])

        dry_prune = self._call("git_worktree_prune", {"project_dir": str(self.repo), "dry_run": True})
        self.assertTrue(dry_prune["ok"])
        pruned = self._call("git_worktree_prune", {"project_dir": str(self.repo), "dry_run": False})
        self.assertTrue(pruned["ok"])
        listed = self._call("git_worktree_list", {"project_dir": str(self.repo)})
        self.assertEqual(listed["count"], 1)

    def test_concurrent_multithreaded_worktree_create_resource_ping_and_remove(self) -> None:
        # Burst 4 concurrent git_worktree_create + 2 resources/read + 2 ping over threaded MCPServer
        requests: list[dict] = [
            {
                "jsonrpc": "2.0",
                "id": f"create-{i}",
                "method": "tools/call",
                "params": {
                    "name": "git_worktree_create",
                    "arguments": {"project_dir": str(self.repo), "name": f"par-{i}"},
                },
            }
            for i in range(4)
        ]
        requests.extend([
            {"jsonrpc": "2.0", "id": "res-1", "method": "resources/read", "params": {"uri": "git://worktrees"}},
            {"jsonrpc": "2.0", "id": "ping-1", "method": "ping"},
            {"jsonrpc": "2.0", "id": "res-2", "method": "resources/read", "params": {"uri": "git://worktrees"}},
            {"jsonrpc": "2.0", "id": "ping-2", "method": "ping"},
        ])

        self.out.seek(0)
        self.out.truncate(0)
        for req in requests:
            self.server.handle_message(req, threaded=True)

        deadline = time.monotonic() + 20.0
        lines: list[str] = []
        while time.monotonic() < deadline:
            with self.server._stdout_lock:
                raw = self.out.getvalue()
            lines = [ln for ln in raw.splitlines() if ln.strip()]
            if len(lines) >= len(requests):
                break
            time.sleep(0.02)

        self.assertEqual(len(lines), len(requests))
        by_id = {json.loads(ln)["id"]: json.loads(ln) for ln in lines}
        for i in range(4):
            resp = by_id[f"create-{i}"]
            self.assertFalse(resp["result"]["isError"], f"create-{i} failed: {resp}")
            self.assertTrue(resp["result"]["structuredContent"]["ok"])
        self.assertEqual(by_id["ping-1"]["result"], {})
        self.assertEqual(by_id["ping-2"]["result"], {})
        self.assertIn("contents", by_id["res-1"]["result"])
        self.assertIn("contents", by_id["res-2"]["result"])

        # .git/info/exclude must contain .worktrees/ exactly once (no race duplication)
        exclude_text = (self.repo / ".git" / "info" / "exclude").read_text(encoding="utf-8")
        self.assertEqual(exclude_text.splitlines().count(".worktrees/"), 1)

        # Now concurrently remove all 4 worktrees in parallel
        rm_reqs = [
            {
                "jsonrpc": "2.0",
                "id": f"rm-{i}",
                "method": "tools/call",
                "params": {
                    "name": "git_worktree_remove",
                    "arguments": {"project_dir": str(self.repo), "target": f"par-{i}", "delete_branch": True},
                },
            }
            for i in range(4)
        ]
        self.out.seek(0)
        self.out.truncate(0)
        for req in rm_reqs:
            self.server.handle_message(req, threaded=True)

        deadline = time.monotonic() + 20.0
        rm_lines: list[str] = []
        while time.monotonic() < deadline:
            with self.server._stdout_lock:
                raw = self.out.getvalue()
            rm_lines = [ln for ln in raw.splitlines() if ln.strip()]
            if len(rm_lines) >= len(rm_reqs):
                break
            time.sleep(0.02)

        self.assertEqual(len(rm_lines), len(rm_reqs))
        for ln in rm_lines:
            parsed = json.loads(ln)
            self.assertFalse(parsed["result"]["isError"], f"remove failed: {parsed}")
            self.assertTrue(parsed["result"]["structuredContent"]["ok"])

        final_list = self._call("git_worktree_list", {"project_dir": str(self.repo)})
        self.assertEqual(final_list["count"], 1)


if __name__ == "__main__":
    unittest.main()
