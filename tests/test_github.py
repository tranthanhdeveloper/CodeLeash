"""Hermetic unit tests for CodeLeash v4.1.0 GitHub toolset (tools/github.py & github://prs/open)."""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from typing import Any

from codeleash.cli import build_registry
from codeleash.config import RootGuard, ServerConfig
from codeleash.lessons import LessonStore
from codeleash.quality_gate import QualityGateStore, compute_workspace_fingerprint
from codeleash.registry import ToolContext
from codeleash.services import ServiceManager


class _FakeRunner:
    """Deterministic fake CommandRunner for offline GitHub CLI unit tests."""

    def __init__(self) -> None:
        self.calls: list[list[str]] = []
        self.branch: str = "feat/github-tools"
        self.gh_installed: bool = True
        self.gh_authenticated: bool = True
        self.pr_diff_text: str = ""
        self.ci_failed_log: str = ""
        self.pr_view_override: dict[str, Any] | None = None
        self.pr_view_raw_stdout: str | None = None
        self.pr_close_error: str | None = None

    def run(
        self,
        cmd: list[str],
        *,
        cwd: str,
        timeout_sec: int = 30,
        req_id: Any = None,
        **_kwargs: Any,
    ) -> dict[str, Any]:
        self.calls.append(list(cmd))
        exe = os.path.basename(cmd[0])

        # Git commands used by github_pr_create & compute_workspace_fingerprint
        if exe == "git":
            if cmd[1:3] == ["rev-parse", "--abbrev-ref"]:
                return {"ok": True, "exit_code": 0, "stdout": f"{self.branch}\n", "stderr": ""}
            if cmd[1:3] == ["rev-parse", "HEAD"]:
                return {"ok": True, "exit_code": 0, "stdout": "abc1234567890\n", "stderr": ""}
            if cmd[1:3] == ["status", "--porcelain"]:
                return {"ok": True, "exit_code": 0, "stdout": "", "stderr": ""}
            if cmd[1] == "diff":
                return {"ok": True, "exit_code": 0, "stdout": "", "stderr": ""}
            return {"ok": True, "exit_code": 0, "stdout": "", "stderr": ""}

        if exe == "gh":
            if not self.gh_installed:
                return {"ok": False, "exit_code": 127, "stdout": "", "stderr": "gh: No such file or directory"}
            if cmd[1] == "--version":
                return {"ok": True, "exit_code": 0, "stdout": "gh version 2.65.0 (2026-01-01)\n", "stderr": ""}
            if cmd[1:3] == ["auth", "status"]:
                if not self.gh_authenticated:
                    return {
                        "ok": False,
                        "exit_code": 1,
                        "stdout": "",
                        "stderr": "You are not logged into any GitHub hosts. To log in, run: gh auth login",
                    }
                return {
                    "ok": True,
                    "exit_code": 0,
                    "stdout": "",
                    "stderr": "github.com\n  ✓ Logged in to github.com account octocat (keyring)\n  - Token: ghp_supersecret12345678901234567890",
                }
            if cmd[1:3] == ["repo", "view"]:
                return {
                    "ok": True,
                    "exit_code": 0,
                    "stdout": json.dumps(
                        {
                            "name": "CodeLeash",
                            "nameWithOwner": "owner/CodeLeash",
                            "defaultBranchRef": {"name": "main"},
                            "isPrivate": False,
                        }
                    ),
                    "stderr": "",
                }
            if cmd[1:3] == ["pr", "list"]:
                return {
                    "ok": True,
                    "exit_code": 0,
                    "stdout": json.dumps(
                        [{"number": 42, "title": "Add GitHub toolset", "state": "OPEN", "isDraft": True}]
                    ),
                    "stderr": "",
                }
            if cmd[1:3] == ["pr", "view"]:
                if self.pr_view_raw_stdout is not None:
                    return {"ok": True, "exit_code": 0, "stdout": self.pr_view_raw_stdout, "stderr": ""}
                if self.pr_view_override is not None:
                    return {"ok": True, "exit_code": 0, "stdout": json.dumps(self.pr_view_override), "stderr": ""}
                return {
                    "ok": True,
                    "exit_code": 0,
                    "stdout": json.dumps(
                        {
                            "number": 42,
                            "title": "Add GitHub toolset",
                            "body": "Summary with token ghp_secret000000000000000000000000",
                            "state": "OPEN",
                            "comments": [{"author": {"login": "reviewer"}, "body": "LGTM"}],
                        }
                    ),
                    "stderr": "",
                }
            if cmd[1:3] == ["pr", "merge"]:
                return {"ok": True, "exit_code": 0, "stdout": "✓ Squashed and merged pull request #42\n", "stderr": ""}
            if cmd[1:3] == ["pr", "close"]:
                if self.pr_close_error is not None:
                    return {"ok": False, "exit_code": 1, "stdout": "", "stderr": self.pr_close_error}
                return {"ok": True, "exit_code": 0, "stdout": "✓ Closed pull request #42\n", "stderr": ""}
            if cmd[1:3] == ["pr", "diff"]:
                return {"ok": True, "exit_code": 0, "stdout": self.pr_diff_text, "stderr": ""}
            if cmd[1:3] == ["pr", "create"]:
                return {"ok": True, "exit_code": 0, "stdout": "owner/CodeLeash/pull/43\n", "stderr": ""}
            if cmd[1:3] == ["pr", "comment"]:
                return {"ok": True, "exit_code": 0, "stdout": "owner/CodeLeash/pull/42#issuecomment-99\n", "stderr": ""}
            if cmd[1:3] == ["pr", "checks"]:
                return {
                    "ok": False,
                    "exit_code": 8,
                    "stdout": json.dumps(
                        [
                            {
                                "name": "pytest",
                                "state": "FAILURE",
                                "bucket": "fail",
                                "link": "/owner/CodeLeash/actions/runs/987654321/job/111",
                            }
                        ]
                    ),
                    "stderr": "",
                }
            if cmd[1:3] == ["run", "view"] and "--log-failed" in cmd:
                return {"ok": True, "exit_code": 0, "stdout": self.ci_failed_log, "stderr": ""}
            if cmd[1:3] == ["issue", "list"]:
                return {
                    "ok": True,
                    "exit_code": 0,
                    "stdout": json.dumps([{"number": 7, "title": "Support gh CLI", "state": "OPEN"}]),
                    "stderr": "",
                }
            if cmd[1:3] == ["issue", "view"]:
                return {
                    "ok": True,
                    "exit_code": 0,
                    "stdout": json.dumps({"number": 7, "title": "Support gh CLI", "body": "Details", "comments": []}),
                    "stderr": "",
                }
            if cmd[1:3] == ["issue", "create"]:
                return {"ok": True, "exit_code": 0, "stdout": "owner/CodeLeash/issues/8\n", "stderr": ""}

        return {"ok": False, "exit_code": 1, "stdout": "", "stderr": f"Unhandled fake cmd: {cmd}"}


class TestGitHubToolset(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(os.path.realpath(self.tmp.name))
        self.repo = self.root / "repo"
        (self.repo / ".git").mkdir(parents=True)
        self.state_dir = self.root / "_state"
        self.state_dir.mkdir(parents=True)
        self.cfg = ServerConfig(
            allowed_roots=[str(self.repo)],
            audit_log_path=self.state_dir / "audit.jsonl",
            agent_mode="off",
        )
        self.runner = _FakeRunner()
        self.registry = build_registry()
        self.ctx = ToolContext(
            config=self.cfg,
            guard=RootGuard(self.cfg),
            runner=self.runner,  # type: ignore[arg-type]
            services=ServiceManager(self.cfg),
        )

    def tearDown(self) -> None:
        self.ctx.services.stop_all()
        self.tmp.cleanup()

    def _invoke(self, name: str, args: dict[str, Any]) -> dict[str, Any]:
        spec = self.registry.get_tool(name)
        self.assertIsNotNone(spec, f"Tool '{name}' not registered")
        assert spec is not None
        return spec.handler(args, self.ctx)

    def test_all_12_github_tools_and_resource_registered(self) -> None:
        tool_names = {t["name"] for t in self.registry.list_tools()}
        expected = {
            "github_auth_status",
            "github_repo_info",
            "github_pr_list",
            "github_pr_view",
            "github_pr_diff",
            "github_pr_create",
            "github_pr_comment",
            "github_pr_merge",
            "github_pr_close",
            "github_ci_status",
            "github_issue_list",
            "github_issue_view",
            "github_issue_create",
        }
        self.assertTrue(expected.issubset(tool_names))
        self.assertIsNotNone(self.registry.get_resource("github://prs/open"))

    def test_auth_status_redacts_secrets_and_handles_missing_gh(self) -> None:
        res = self._invoke("github_auth_status", {})
        self.assertTrue(res["ok"])
        self.assertTrue(res["authenticated"])
        self.assertNotIn("ghp_supersecret", res["details"])

        self.runner.gh_installed = False
        missing = self._invoke("github_auth_status", {})
        self.assertFalse(missing["ok"])
        self.assertFalse(missing["gh_installed"])
        self.assertIn("brew install gh", missing["hint"])

    def test_pr_diff_filters_noisy_lockfiles(self) -> None:
        self.runner.pr_diff_text = (
            "diff --git a/package-lock.json b/package-lock.json\n"
            "--- a/package-lock.json\n+++ b/package-lock.json\n@@ -1 +1 @@\n-old\n+new\n"
            "diff --git a/src/app.py b/src/app.py\n"
            "--- a/src/app.py\n+++ b/src/app.py\n@@ -1 +1 @@\n-x = 1\n+x = 2\n"
        )
        res = self._invoke("github_pr_diff", {"project_dir": str(self.repo), "pr_number": 42})
        self.assertTrue(res["ok"])
        self.assertEqual(res["filtered_files"], ["package-lock.json"])
        self.assertIn("src/app.py", res["diff"])
        self.assertNotIn("package-lock.json", res["diff"])

    def test_pr_create_blocks_protected_branch_and_enforces_quality_gate(self) -> None:
        # 1. Protected branch blocked
        self.runner.branch = "main"
        with self.assertRaises(PermissionError):
            self._invoke("github_pr_create", {"project_dir": str(self.repo), "title": "Direct main PR"})

        # 2. Feature branch blocked until Quality Gate stamped
        self.runner.branch = "feat/new-ui"
        blocked = self._invoke("github_pr_create", {"project_dir": str(self.repo), "title": "Feature PR"})
        self.assertFalse(blocked["ok"])
        self.assertTrue(blocked["quality_gate_blocked"])
        self.assertIn("next_action", blocked)

        # 3. Stamp compliance + tests -> allowed for both draft=True and draft=False
        fp = compute_workspace_fingerprint(str(self.repo), self.runner)["fingerprint"]  # type: ignore[arg-type]
        gate = QualityGateStore(state_dir=self.state_dir)
        gate.record(project_dir=str(self.repo), kind="compliance", fingerprint=fp, passed=True)
        gate.record(project_dir=str(self.repo), kind="verify", fingerprint=fp, passed=True)

        draft_pr = self._invoke(
            "github_pr_create",
            {"project_dir": str(self.repo), "title": "WIP Feature", "draft": True, "labels": ["enhancement"]},
        )
        self.assertTrue(draft_pr["ok"])
        self.assertTrue(draft_pr["draft"])
        self.assertIn("--draft", self.runner.calls[-1])

        ready_pr = self._invoke(
            "github_pr_create",
            {"project_dir": str(self.repo), "title": "Ready Feature", "draft": False},
        )
        self.assertTrue(ready_pr["ok"])
        self.assertFalse(ready_pr["draft"])
        self.assertNotIn("--draft", self.runner.calls[-1])

    def test_ci_status_parses_failed_logs_and_matches_bug_lessons(self) -> None:
        LessonStore(state_dir=self.state_dir).record(
            project_dir=str(self.repo),
            title="Avoid bare KeyError in config loader",
            symptom="CI test_alpha fails with AssertionError",
            root_cause="Missing default value when reading optional key",
            instead_do="Use dict.get with explicit default",
            error_signature="AssertionError: expected 1 got 2",
        )
        self.runner.ci_failed_log = (
            "FAILED tests/test_core.py::test_alpha - AssertionError: expected 1 got 2\n"
            "src/service.py:42:5: F401 `os` imported but unused\n"
        )
        res = self._invoke("github_ci_status", {"project_dir": str(self.repo), "pr_number": 42})
        self.assertTrue(res["ok"])
        self.assertEqual(res["failed_run_id"], 987654321)
        self.assertGreaterEqual(res["parsed_failures"]["total_failures"], 2)
        self.assertTrue(res.get("known_bug_matches"))

    def test_pr_comment_issue_create_and_flag_injection_block(self) -> None:
        c = self._invoke(
            "github_pr_comment",
            {"project_dir": str(self.repo), "pr_number": 42, "body": "Fixed lint error."},
        )
        self.assertTrue(c["ok"])
        self.assertIn("issuecomment-99", c["url"])

        iss = self._invoke(
            "github_issue_create",
            {
                "project_dir": str(self.repo),
                "title": "Add release notes",
                "body": "Document v4.1.0",
                "labels": ["docs"],
            },
        )
        self.assertTrue(iss["ok"])
        self.assertIn("/issues/8", iss["url"])

        with self.assertRaises(PermissionError):
            self._invoke("github_pr_list", {"project_dir": str(self.repo), "author": "--web"})

        # Resource github://prs/open
        res_spec = self.registry.get_resource("github://prs/open")
        assert res_spec is not None
        snap = res_spec.handler(self.ctx)
        self.assertEqual(len(snap["repos"]), 1)
        self.assertEqual(snap["repos"][0]["count"], 1)

    def test_pr_merge_fail_closed_gates_dry_run_and_merge(self) -> None:
        # 1. Blocks draft PR
        self.runner.pr_view_override = {
            "number": 42,
            "title": "WIP",
            "state": "OPEN",
            "isDraft": True,
            "mergeable": "MERGEABLE",
            "statusCheckRollup": [],
        }
        draft = self._invoke("github_pr_merge", {"project_dir": str(self.repo), "pr_number": 42})
        self.assertFalse(draft["ok"])
        self.assertIn("draft", draft["error"].lower())

        # 2. Blocks conflicting PR
        self.runner.pr_view_override = {
            "number": 42,
            "title": "Conflict",
            "state": "OPEN",
            "isDraft": False,
            "mergeable": "CONFLICTING",
            "statusCheckRollup": [],
        }
        conflict = self._invoke("github_pr_merge", {"project_dir": str(self.repo), "pr_number": 42})
        self.assertFalse(conflict["ok"])
        self.assertIn("conflict", conflict["error"].lower())

        # 3. Blocks failing / pending CI when require_green_ci=True
        self.runner.pr_view_override = {
            "number": 42,
            "title": "Red CI",
            "state": "OPEN",
            "isDraft": False,
            "mergeable": "MERGEABLE",
            "statusCheckRollup": [
                {"name": "pytest", "status": "COMPLETED", "conclusion": "FAILURE"},
                {"name": "lint", "status": "IN_PROGRESS", "conclusion": ""},
            ],
        }
        red_ci = self._invoke("github_pr_merge", {"project_dir": str(self.repo), "pr_number": 42})
        self.assertFalse(red_ci["ok"])
        self.assertTrue(red_ci["ci_blocked"])
        self.assertEqual(len(red_ci["failing_checks"]), 1)
        self.assertEqual(len(red_ci["pending_checks"]), 1)

        # 4. Green CI -> dry_run succeeds without calling gh pr merge
        self.runner.pr_view_override = {
            "number": 42,
            "title": "Ready PR",
            "state": "OPEN",
            "isDraft": False,
            "mergeable": "MERGEABLE",
            "headRefName": "feat/ready",
            "baseRefName": "main",
            "url": "https://github.com/owner/CodeLeash/pull/42",
            "statusCheckRollup": [{"name": "pytest", "status": "COMPLETED", "conclusion": "SUCCESS"}],
        }
        dry = self._invoke(
            "github_pr_merge",
            {"project_dir": str(self.repo), "pr_number": 42, "method": "squash", "dry_run": True},
        )
        self.assertTrue(dry["ok"])
        self.assertTrue(dry["dry_run"])
        self.assertTrue(dry["ready_to_merge"])
        self.assertFalse(any(c[1:3] == ["pr", "merge"] for c in self.runner.calls))

        # 5. Live merge calls gh pr merge --squash --delete-branch and never --admin
        merged = self._invoke(
            "github_pr_merge",
            {"project_dir": str(self.repo), "pr_number": 42, "method": "squash", "delete_branch": True},
        )
        self.assertTrue(merged["ok"], merged)
        self.assertTrue(merged["merged"])
        last_cmd = self.runner.calls[-1]
        self.assertEqual(last_cmd[:4], ["gh", "pr", "merge", "42"])
        self.assertIn("--squash", last_cmd)
        self.assertIn("--delete-branch", last_cmd)
        self.assertNotIn("--admin", last_cmd)

    def test_github_pr_close_lifecycle_and_guards(self) -> None:
        # 1. Input validation guards
        with self.assertRaises(ValueError):
            self._invoke("github_pr_close", {"project_dir": str(self.repo), "pr_number": 0})
        with self.assertRaises(ValueError):
            self._invoke("github_pr_close", {"project_dir": str(self.repo), "pr_number": 42, "comment": 123})
        with self.assertRaises(ValueError):
            self._invoke("github_pr_close", {"project_dir": str(self.repo), "pr_number": 42, "comment": "bad\x00comment"})
        with self.assertRaises(ValueError):
            self._invoke("github_pr_close", {"project_dir": str(self.repo), "pr_number": 42, "comment": "x" * 65_537})

        # 2. Malformed and non-object JSON from gh pr view
        self.runner.pr_view_raw_stdout = "not-json"
        bad_json = self._invoke("github_pr_close", {"project_dir": str(self.repo), "pr_number": 42})
        self.assertFalse(bad_json["ok"])
        self.assertIn("json", bad_json["error"].lower())

        self.runner.pr_view_raw_stdout = "null"
        null_json = self._invoke("github_pr_close", {"project_dir": str(self.repo), "pr_number": 42})
        self.assertFalse(null_json["ok"])
        self.assertIn("non-object", null_json["error"].lower())
        self.runner.pr_view_raw_stdout = None

        # 3. Refuses closing an already MERGED PR and unexpected states
        self.runner.calls.clear()
        self.runner.pr_view_override = {
            "number": 42,
            "title": "Merged PR",
            "state": "MERGED",
            "headRefName": "feat/done",
            "baseRefName": "main",
            "url": "https://github.com/owner/CodeLeash/pull/42",
        }
        merged_err = self._invoke("github_pr_close", {"project_dir": str(self.repo), "pr_number": 42})
        self.assertFalse(merged_err["ok"])
        self.assertIn("merged", merged_err["error"].lower())

        self.runner.pr_view_override = {"number": 42, "state": "UNKNOWN"}
        unknown_err = self._invoke("github_pr_close", {"project_dir": str(self.repo), "pr_number": 42})
        self.assertFalse(unknown_err["ok"])
        self.assertIn("unexpected state", unknown_err["error"].lower())

        # 4. Idempotent when PR is already CLOSED
        self.runner.calls.clear()
        self.runner.pr_view_override = {
            "number": 42,
            "title": "Closed PR",
            "state": "CLOSED",
            "headRefName": "feat/old",
            "baseRefName": "main",
            "url": "https://github.com/owner/CodeLeash/pull/42",
        }
        already = self._invoke("github_pr_close", {"project_dir": str(self.repo), "pr_number": 42})
        self.assertTrue(already["ok"], already)
        self.assertTrue(already["already_closed"])
        self.assertFalse(already["closed"])
        self.assertFalse(any(c[1:3] == ["pr", "close"] for c in self.runner.calls))

        # 5. dry_run previews without calling gh pr close
        self.runner.calls.clear()
        self.runner.pr_view_override = {
            "number": 42,
            "title": "Superseded PR",
            "state": "OPEN",
            "headRefName": "feat/superseded",
            "baseRefName": "main",
            "url": "https://github.com/owner/CodeLeash/pull/42",
        }
        dry = self._invoke(
            "github_pr_close",
            {
                "project_dir": str(self.repo),
                "pr_number": 42,
                "comment": "Superseded by #45",
                "delete_branch": True,
                "dry_run": True,
            },
        )
        self.assertTrue(dry["ok"], dry)
        self.assertTrue(dry["dry_run"])
        self.assertTrue(dry["ready_to_close"])
        self.assertTrue(dry["comment_provided"])
        self.assertFalse(any(c[1:3] == ["pr", "close"] for c in self.runner.calls))

        # 6. Default close omits --delete-branch and whitespace-only comment
        self.runner.calls.clear()
        default_close = self._invoke(
            "github_pr_close",
            {"project_dir": str(self.repo), "pr_number": 42, "comment": "   "},
        )
        self.assertTrue(default_close["ok"], default_close)
        self.assertTrue(default_close["closed"])
        self.assertFalse(default_close["delete_branch"])
        self.assertFalse(default_close["comment_posted"])
        self.assertEqual(self.runner.calls[-1], ["gh", "pr", "close", "42"])

        # 7. Live close with leading-dash comment, delete_branch=True, and repo passes exact bound args
        self.runner.calls.clear()
        closed = self._invoke(
            "github_pr_close",
            {
                "project_dir": str(self.repo),
                "pr_number": 42,
                "comment": "--superseded by #45",
                "delete_branch": True,
                "repo": "owner/CodeLeash",
            },
        )
        self.assertTrue(closed["ok"], closed)
        self.assertTrue(closed["closed"])
        self.assertFalse(closed["already_closed"])
        self.assertTrue(closed["comment_posted"])
        self.assertTrue(closed["delete_branch"])
        self.assertEqual(
            self.runner.calls[-1],
            ["gh", "pr", "close", "42", "--comment=--superseded by #45", "--delete-branch", "--repo", "owner/CodeLeash"],
        )

        # 8. Error propagation when gh pr close fails
        self.runner.calls.clear()
        self.runner.pr_close_error = "HTTP 403: Resource not accessible"
        close_err = self._invoke("github_pr_close", {"project_dir": str(self.repo), "pr_number": 42})
        self.runner.pr_close_error = None
        self.assertFalse(close_err["ok"])
        self.assertIn("403", close_err["error"])


if __name__ == "__main__":
    unittest.main()
