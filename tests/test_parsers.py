"""Unit tests for Docker JSON-lines parser and Xcode diagnostics extractor."""

from __future__ import annotations

import unittest

from local_dev_mcp.tools.docker import parse_json_lines
from local_dev_mcp.tools.xcode import extract_xcode_diagnostics


class TestParsers(unittest.TestCase):
    def test_parse_json_lines(self) -> None:
        ndjson = '{"ID":"abc","Names":"api"}\n{"ID":"def","Names":"db"}\n'
        parsed = parse_json_lines(ndjson)
        self.assertEqual(len(parsed), 2)
        self.assertEqual(parsed[0]["Names"], "api")
        self.assertEqual(parsed[1]["Names"], "db")

    def test_parse_json_array(self) -> None:
        arr = '[{"Name":"web","State":"running"}]'
        parsed = parse_json_lines(arr)
        self.assertEqual(len(parsed), 1)
        self.assertEqual(parsed[0]["State"], "running")

    def test_extract_xcode_diagnostics(self) -> None:
        log = (
            "/app/Foo.swift:42:10: error: cannot find 'bar' in scope\n"
            "/app/Foo.swift:12:5: warning: variable 'x' was never used\n"
            "** BUILD FAILED **\n"
        )
        diag = extract_xcode_diagnostics(log)
        self.assertEqual(diag["error_count"], 2)
        self.assertEqual(diag["warning_count"], 1)


if __name__ == "__main__":
    unittest.main()
