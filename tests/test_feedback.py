"""Unit tests for AI tool/input feedback store, MCP tools, resource, and prompt."""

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


class TestToolFeedback(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(os.path.realpath(self.tmp.name))
        self.state_dir = self.root / "_state"
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.project = self.root / "repo"
        self.project.mkdir(parents=True, exist_ok=True)

        self.cfg = ServerConfig(
            allowed_roots=[str(self.project)],
            audit_log_path=self.state_dir / "audit.jsonl",
        )
        self.registry = build_registry()
        self.out = io.StringIO()
        self.server = MCPServer(self.cfg, self.registry, stdout=self.out)

    def tearDown(self) -> None:
        self.server.shutdown()
        self.tmp.cleanup()

    def _call(self, name: str, arguments: dict) -> dict:
        self.out.seek(0)
        self.out.truncate(0)
        self.server.handle_message(
            {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": arguments}},
            threaded=False,
        )
        return json.loads(self.out.getvalue().strip())["result"]["structuredContent"]

    def _rpc(self, method: str, params: dict | None = None) -> dict:
        self.out.seek(0)
        self.out.truncate(0)
        self.server.handle_message(
            {"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}},
            threaded=False,
        )
        return json.loads(self.out.getvalue().strip())

    def test_submit_redacts_secrets_and_ranks_hotspots(self) -> None:
        r1 = self._call(
            "submit_tool_feedback",
            {
                "tool_name": "apply_patch",
                "category": "unclear_schema",
                "severity": "high",
                "summary": "Ambiguous old_text error should suggest line numbers",
                "details": "Failed when token=sk-1234567890abcdef1234567890 was in snippet",
                "sample_input": {"file_path": "a.py", "api_key": "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"},
                "suggested_fix": "Return candidate line numbers where old_text matched.",
                "client_name": "claude-desktop",
            },
        )
        self.assertTrue(r1["ok"])
        fb = r1["feedback"]
        self.assertIn("[REDACTED]", fb["details"])
        self.assertIn("[REDACTED]", fb["sample_input"])
        self.assertNotIn("sk-1234567890abcdef", fb["details"])

        # Add a second feedback on the same (tool_name, category) and a lower-priority one on another tool
        self._call(
            "submit_tool_feedback",
            {
                "tool_name": "apply_patch",
                "category": "unclear_schema",
                "severity": "medium",
                "summary": "Need clearer hint when replace_all=false",
            },
        )
        self._call(
            "submit_tool_feedback",
            {
                "tool_name": "git_inspect",
                "category": "too_verbose",
                "severity": "low",
                "summary": "Diff includes generated svg files",
            },
        )

        reviewed = self._call("review_tool_feedback", {"status": "open"})
        self.assertTrue(reviewed["ok"])
        self.assertEqual(reviewed["returned_count"], 3)
        # Top hotspot must be (apply_patch, unclear_schema) with count=2, priority_score=6
        self.assertEqual(reviewed["hotspots"][0]["tool_name"], "apply_patch")
        self.assertEqual(reviewed["hotspots"][0]["count"], 2)
        self.assertEqual(reviewed["hotspots"][0]["priority_score"], 6)

        # Resolve the first feedback item
        upd = self._call(
            "update_feedback_status",
            {
                "feedback_id": fb["feedback_id"],
                "status": "resolved",
                "resolution_note": "Added candidate line numbers in apply_patch error.",
            },
        )
        self.assertTrue(upd["ok"])
        self.assertEqual(upd["feedback"]["status"], "resolved")

        # Open count drops to 2
        after = self._call("review_tool_feedback", {"status": "open"})
        self.assertEqual(after["returned_count"], 2)
        self.assertEqual(after["status_counts"].get("resolved"), 1)

    def test_feedback_resource_and_prompt_registered(self) -> None:
        self._call(
            "submit_tool_feedback",
            {
                "tool_name": "job_start",
                "category": "missing_feature",
                "severity": "medium",
                "summary": "Support gradle wrapper",
            },
        )
        res = self._rpc("resources/read", {"uri": "dev://feedback/open"})
        data = json.loads(res["result"]["contents"][0]["text"])
        self.assertTrue(data["ok"])
        self.assertEqual(data["returned_count"], 1)

        prompt = self._rpc("prompts/get", {"name": "review_mcp_feedback", "arguments": {"tool_name": "job_start"}})
        self.assertIn("job_start", prompt["result"]["messages"][0]["content"]["text"])


if __name__ == "__main__":
    unittest.main()
