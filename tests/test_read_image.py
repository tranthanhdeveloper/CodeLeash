"""Unit tests for the safe read_image MCP tool and MCP image content block support."""

from __future__ import annotations

import base64
import io
import json
import os
import struct
import tempfile
import unittest
import zlib
from pathlib import Path

from local_dev_mcp.cli import build_registry
from local_dev_mcp.config import MAX_READ_FILE_BYTES, ServerConfig
from local_dev_mcp.protocol import MCPServer


def _make_minimal_png(width: int = 8, height: int = 6) -> bytes:
    """Create a valid minimal RGB PNG using Python stdlib only."""
    def _chunk(ctype: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(ctype + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + ctype + data + struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    raw_rows = b"".join(b"\x00" + (b"\x10\x80\xff" * width) for _ in range(height))
    idat = zlib.compress(raw_rows)
    return b"\x89PNG\r\n\x1a\n" + _chunk(b"IHDR", ihdr) + _chunk(b"IDAT", idat) + _chunk(b"IEND", b"")


def _make_minimal_jpeg(width: int = 32, height: int = 24) -> bytes:
    """Create a valid JPEG header with SOF0 dimensions for magic-byte & dimension verification."""
    sof0_payload = struct.pack(">BHHB", 8, height, width, 1) + b"\x01\x11\x00"
    sof0 = b"\xff\xc0" + struct.pack(">H", len(sof0_payload) + 2) + sof0_payload
    return b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00" + sof0 + b"\xff\xd9"


def _make_minimal_webp_vp8x(width: int = 40, height: int = 20) -> bytes:
    """Create a valid WebP VP8X container header with width/height."""
    w_bytes = (width - 1).to_bytes(3, "little")
    h_bytes = (height - 1).to_bytes(3, "little")
    vp8x_body = b"\x00\x00\x00\x00" + w_bytes + h_bytes
    riff_payload = b"WEBP" + b"VP8X" + struct.pack("<I", len(vp8x_body)) + vp8x_body
    return b"RIFF" + struct.pack("<I", len(riff_payload)) + riff_payload


class TestReadImage(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(os.path.realpath(self.tmp.name))
        self.state_dir = self.root / "_state"
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.project = self.root / "app"
        self.project.mkdir(parents=True, exist_ok=True)
        self.outside = self.root / "outside"
        self.outside.mkdir(parents=True, exist_ok=True)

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

    def _call_raw(self, name: str, arguments: dict) -> dict:
        self.out.seek(0)
        self.out.truncate(0)
        self.server.handle_message(
            {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": arguments}},
            threaded=False,
        )
        return json.loads(self.out.getvalue().strip())["result"]

    def test_read_image_valid_png_returns_mcp_image_block_and_clean_metadata(self) -> None:
        png_bytes = _make_minimal_png(16, 12)
        img_path = self.project / "mockup.png"
        img_path.write_bytes(png_bytes)

        result = self._call_raw("read_image", {"project_dir": str(self.project), "file_path": "mockup.png"})
        self.assertFalse(result["isError"])

        meta = result["structuredContent"]
        self.assertTrue(meta["ok"])
        self.assertEqual(meta["mime_type"], "image/png")
        self.assertEqual(meta["width"], 16)
        self.assertEqual(meta["height"], 12)
        self.assertFalse(meta["resized"])
        self.assertNotIn("_mcp_content", meta)
        self.assertNotIn("data", meta)

        blocks = result["content"]
        self.assertEqual(len(blocks), 2)
        self.assertEqual(blocks[0]["type"], "text")
        self.assertEqual(blocks[1]["type"], "image")
        self.assertEqual(blocks[1]["mimeType"], "image/png")
        self.assertEqual(base64.b64decode(blocks[1]["data"]), png_bytes)

    def test_read_image_valid_jpeg_and_webp(self) -> None:
        (self.project / "photo.jpg").write_bytes(_make_minimal_jpeg(32, 24))
        (self.project / "banner.webp").write_bytes(_make_minimal_webp_vp8x(40, 20))

        jpg_res = self._call_raw(
            "read_image", {"project_dir": str(self.project), "file_path": "photo.jpg", "max_dimension": 0}
        )
        self.assertFalse(jpg_res["isError"])
        self.assertEqual(jpg_res["structuredContent"]["mime_type"], "image/jpeg")
        self.assertEqual(jpg_res["structuredContent"]["width"], 32)
        self.assertEqual(jpg_res["structuredContent"]["height"], 24)
        self.assertEqual(jpg_res["content"][1]["mimeType"], "image/jpeg")

        webp_res = self._call_raw(
            "read_image", {"project_dir": str(self.project), "file_path": "banner.webp", "max_dimension": 0}
        )
        self.assertFalse(webp_res["isError"])
        self.assertEqual(webp_res["structuredContent"]["mime_type"], "image/webp")
        self.assertEqual(webp_res["structuredContent"]["width"], 40)
        self.assertEqual(webp_res["structuredContent"]["height"], 20)
        self.assertEqual(webp_res["content"][1]["mimeType"], "image/webp")

    def test_read_image_blocks_fake_png_magic_mismatch(self) -> None:
        fake = self.project / "fake.png"
        fake.write_text("API_KEY=super_secret_value\n", encoding="utf-8")

        result = self._call_raw("read_image", {"project_dir": str(self.project), "file_path": "fake.png"})
        self.assertTrue(result["isError"])
        self.assertIn("magic header mismatch", result["structuredContent"]["error"].lower())

    def test_read_image_blocks_disallowed_ext_outside_root_and_oversized(self) -> None:
        # Disallowed extension
        txt = self.project / "notes.txt"
        txt.write_text("hello", encoding="utf-8")
        res_txt = self._call_raw("read_image", {"project_dir": str(self.project), "file_path": "notes.txt"})
        self.assertTrue(res_txt["isError"])
        self.assertIn("unsupported image format", res_txt["structuredContent"]["error"].lower())

        # Outside approved root
        out_img = self.outside / "secret.png"
        out_img.write_bytes(_make_minimal_png(4, 4))
        res_out = self._call_raw("read_image", {"file_path": str(out_img)})
        self.assertTrue(res_out["isError"])

        # Oversized (> 5MB)
        big = self.project / "huge.png"
        big.write_bytes(_make_minimal_png(4, 4) + (b"\x00" * (MAX_READ_FILE_BYTES + 16)))
        res_big = self._call_raw("read_image", {"project_dir": str(self.project), "file_path": "huge.png"})
        self.assertTrue(res_big["isError"])
        self.assertIn("too large", res_big["structuredContent"]["error"].lower())


if __name__ == "__main__":
    unittest.main()
