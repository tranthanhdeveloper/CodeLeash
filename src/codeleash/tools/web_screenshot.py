"""Headless localhost web screenshot & visual-diagnostic tool (Playwright + macOS Chrome fallback, zero Python deps)."""

from __future__ import annotations

import base64
import json
import os
import secrets
import shutil
import subprocess
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from ..config import MAX_READ_FILE_BYTES, build_macos_path
from ..gc import prune_temp_files, should_run_lazy_gc, temp_screenshots_dir
from ..quality_gate import QualityGateStore, compute_workspace_fingerprint
from ..registry import Registry, ToolContext
from .workspace import _maybe_resize_image_with_sips, _verify_image_magic_and_dimensions

_ALLOWED_LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
_ALLOWED_SCHEMES = frozenset({"http", "https"})

VIEWPORT_PRESETS: dict[str, tuple[int, int]] = {
    "desktop": (1440, 900),
    "mobile": (390, 844),
    "tablet": (768, 1024),
}

_MACOS_CHROME_CANDIDATES: tuple[str, ...] = (
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    "/Applications/Chromium.app/Contents/MacOS/Chromium",
    "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
    "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
)

_PLAYWRIGHT_CAPTURE_SCRIPT = r"""
const cfg = JSON.parse(process.env.CODELEASH_SCREENSHOT_CFG || '{}');
const reqPaths = cfg.requirePaths || [];
let pw = null;
for (const modName of ['playwright', 'playwright-core']) {
  for (const base of reqPaths) {
    try {
      const resolved = require.resolve(modName, { paths: [base] });
      pw = require(resolved);
      break;
    } catch (_) {}
  }
  if (pw) break;
  try { pw = require(modName); break; } catch (_) {}
}
if (!pw || !pw.chromium) {
  process.stderr.write('PLAYWRIGHT_NOT_FOUND');
  process.exit(2);
}
(async () => {
  let browser;
  try {
    browser = await pw.chromium.launch({ headless: true });
  } catch (err) {
    process.stderr.write('PLAYWRIGHT_LAUNCH_FAILED: ' + String(err && err.message ? err.message : err));
    process.exit(3);
  }
  try {
    const context = await browser.newContext({
      viewport: { width: cfg.width, height: cfg.height },
      colorScheme: cfg.colorScheme || 'light',
      ignoreHTTPSErrors: true,
    });
    const page = await context.newPage();
    const allowedHosts = new Set(['localhost', '127.0.0.1', '::1', '[::1]']);
    await page.route('**/*', (route) => {
      const reqUrl = route.request().url();
      if (reqUrl.startsWith('data:') || reqUrl.startsWith('blob:') || reqUrl.startsWith('about:')) {
        return route.continue();
      }
      try {
        const u = new URL(reqUrl);
        if ((u.protocol === 'http:' || u.protocol === 'https:') && allowedHosts.has(u.hostname.toLowerCase())) {
          return route.continue();
        }
      } catch (_) {}
      return route.abort('blockedbyclient');
    });
    const consoleErrors = [];
    const consoleWarnings = [];
    const pageErrors = [];
    const failedRequests = [];
    page.on('console', (msg) => {
      const t = msg.type();
      if (t === 'error' && consoleErrors.length < 30) consoleErrors.push(msg.text());
      else if (t === 'warning' && consoleWarnings.length < 20) consoleWarnings.push(msg.text());
    });
    page.on('pageerror', (err) => {
      if (pageErrors.length < 20) pageErrors.push(String(err && err.message ? err.message : err));
    });
    page.on('requestfailed', (req) => {
      if (failedRequests.length < 30) {
        const f = req.failure();
        failedRequests.push({ url: req.url(), method: req.method(), error: f ? f.errorText : 'failed' });
      }
    });
    page.on('response', (resp) => {
      if (resp.status() >= 400 && failedRequests.length < 30) {
        failedRequests.push({ url: resp.url(), status: resp.status(), type: resp.request().resourceType() });
      }
    });
    const navTimeout = Math.max(5000, (cfg.timeoutSec || 25) * 1000);
    const deadline = Date.now() + navTimeout;
    await page.goto(cfg.url, { waitUntil: 'load', timeout: navTimeout });
    const remaining = deadline - Date.now();
    if (remaining > 500) {
      await page.waitForLoadState('networkidle', { timeout: Math.min(4000, remaining) }).catch(() => {});
    }
    if (cfg.waitMs > 0) await page.waitForTimeout(cfg.waitMs);
    const finalUrl = page.url();
    const parsedFinal = new URL(finalUrl);
    if (!allowedHosts.has(parsedFinal.hostname.toLowerCase())) {
      throw new Error('Blocked redirect to non-localhost host: ' + parsedFinal.hostname);
    }
    const domInfo = await page.evaluate(() => {
      const imgs = Array.from(document.querySelectorAll('img'));
      const broken = imgs
        .filter((img) => !img.complete || img.naturalWidth === 0)
        .slice(0, 20)
        .map((img) => ({ src: img.getAttribute('src') || '', alt: img.getAttribute('alt') || '' }));
      return { title: document.title || '', brokenImages: broken, totalImages: imgs.length };
    });
    await page.screenshot({ path: cfg.outPath, fullPage: Boolean(cfg.fullPage), type: 'png' });
    process.stdout.write(JSON.stringify({
      ok: true,
      title: domInfo.title,
      final_url: finalUrl,
      total_images: domInfo.totalImages,
      broken_images: domInfo.brokenImages,
      console_errors: consoleErrors,
      console_warnings: consoleWarnings,
      page_errors: pageErrors,
      failed_requests: failedRequests,
    }));
  } finally {
    await browser.close();
  }
})().catch((err) => {
  process.stderr.write(String(err && err.stack ? err.stack : err));
  process.exit(1);
});
""".strip()


def validate_localhost_url(raw_url: str) -> str:
    """Strictly allow only localhost/127.0.0.1/::1 HTTP(S) URLs (fail-closed anti-SSRF guard)."""
    cleaned = (raw_url or "").strip()
    if not cleaned:
        raise ValueError("Missing required parameter: 'url'.")
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in cleaned):
        raise ValueError("URL must not contain whitespace or control characters.")
    if "\\" in cleaned:
        raise PermissionError("Backslashes are not permitted in web_screenshot URLs.")
    parsed = urlparse(cleaned)
    scheme = (parsed.scheme or "").lower()
    if scheme not in _ALLOWED_SCHEMES:
        raise PermissionError(
            f"Unsupported URL scheme '{scheme or '(none)'}'. Only http:// and https:// localhost URLs are allowed."
        )
    if parsed.username is not None or parsed.password is not None:
        raise PermissionError("URL credentials (user:pass@) are not permitted in web_screenshot.")
    host = (parsed.hostname or "").lower()
    if host not in _ALLOWED_LOCAL_HOSTS:
        raise PermissionError(
            f"Host '{host or '(none)'}' is blocked by web_screenshot anti-SSRF guard. "
            "Only localhost, 127.0.0.1, or ::1 URLs are permitted."
        )
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError(f"Invalid port in URL: {exc}") from exc
    if port is not None and not (1 <= port <= 65535):
        raise ValueError(f"Invalid port: {port}")
    return cleaned


def resolve_viewport(args: dict[str, Any]) -> tuple[int, int, str]:
    """Resolve viewport dimensions from preset ('desktop'/'mobile'/'tablet') or explicit width/height."""
    preset = str(args.get("viewport") or "desktop").strip().lower()
    if preset not in VIEWPORT_PRESETS:
        raise ValueError(f"Invalid viewport preset '{preset}'. Allowed: {sorted(VIEWPORT_PRESETS.keys())}.")
    default_w, default_h = VIEWPORT_PRESETS[preset]
    try:
        width = int(args["width"]) if args.get("width") is not None else default_w
        height = int(args["height"]) if args.get("height") is not None else default_h
    except (TypeError, ValueError) as exc:
        raise ValueError(f"Viewport width/height must be integers: {exc}") from exc
    if not (320 <= width <= 2560) or not (320 <= height <= 2560):
        raise ValueError("Viewport width and height must be between 320 and 2560 pixels.")
    return width, height, preset


def _find_chrome_binary(enriched_path: str) -> str | None:
    for cand in _MACOS_CHROME_CANDIDATES:
        if os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
    for name in ("google-chrome", "chromium", "chromium-browser"):
        found = shutil.which(name, path=enriched_path)
        if found:
            return found
    return None


def _has_playwright_package(project_dir: str | None) -> list[str]:
    search_paths: list[str] = []
    if project_dir:
        nm = Path(project_dir) / "node_modules"
        if (nm / "playwright").is_dir() or (nm / "playwright-core").is_dir():
            search_paths.append(project_dir)
    return search_paths


def _prepare_managed_output_path(state_dir: Path) -> str:
    shots_dir = temp_screenshots_dir(state_dir)
    if shots_dir.is_symlink():
        raise PermissionError(f"Refusing to write screenshot into symlinked temp dir: {shots_dir}")
    shots_dir.mkdir(parents=True, exist_ok=True)
    real_shots = os.path.realpath(str(shots_dir))
    filename = f"web_{int(time.time())}_{secrets.token_hex(3)}.png"
    out_path = os.path.join(real_shots, filename)
    if os.path.islink(out_path) or os.path.realpath(os.path.dirname(out_path)) != real_shots:
        raise PermissionError(f"Screenshot path escapes managed temp directory: {out_path}")
    if should_run_lazy_gc("temp_files", min_interval_sec=300.0):
        prune_temp_files(state_dir)
    return out_path


def _capture_with_playwright(
    *,
    node_bin: str,
    require_paths: list[str],
    url: str,
    out_path: str,
    width: int,
    height: int,
    full_page: bool,
    color_scheme: str,
    wait_ms: int,
    timeout_sec: int,
    enriched_path: str,
) -> dict[str, Any] | None:
    env = os.environ.copy()
    env["PATH"] = enriched_path
    env["CODELEASH_SCREENSHOT_CFG"] = json.dumps(
        {
            "url": url,
            "outPath": out_path,
            "width": width,
            "height": height,
            "fullPage": full_page,
            "colorScheme": color_scheme,
            "waitMs": wait_ms,
            "timeoutSec": timeout_sec,
            "requirePaths": require_paths,
        }
    )
    try:
        proc = subprocess.run(
            [node_bin, "-e", _PLAYWRIGHT_CAPTURE_SCRIPT],
            cwd=require_paths[0] if require_paths else os.path.dirname(out_path),
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout_sec + 10,
            check=False,
        )
    except subprocess.TimeoutExpired:
        Path(out_path).unlink(missing_ok=True)
        return {
            "ok": False,
            "engine": "playwright",
            "error": f"Playwright screenshot timed out after {timeout_sec + 10}s.",
        }
    if proc.returncode == 2 and "PLAYWRIGHT_NOT_FOUND" in (proc.stderr or ""):
        return None
    if proc.returncode == 3 and "PLAYWRIGHT_LAUNCH_FAILED" in (proc.stderr or ""):
        Path(out_path).unlink(missing_ok=True)
        return None
    if proc.returncode != 0:
        Path(out_path).unlink(missing_ok=True)
        return {
            "ok": False,
            "engine": "playwright",
            "error": (proc.stderr or proc.stdout or f"Playwright exited with code {proc.returncode}").strip()[:2000],
        }
    try:
        diag = json.loads((proc.stdout or "{}").strip())
    except json.JSONDecodeError:
        diag = {}
    return {
        "ok": True,
        "engine": "playwright",
        "title": diag.get("title", ""),
        "final_url": diag.get("final_url", url),
        "total_images": diag.get("total_images", 0),
        "broken_images": diag.get("broken_images", []),
        "console_errors": diag.get("console_errors", []),
        "console_warnings": diag.get("console_warnings", []),
        "page_errors": diag.get("page_errors", []),
        "failed_requests": diag.get("failed_requests", []),
    }


def _capture_with_chrome(
    *,
    chrome_bin: str,
    url: str,
    out_path: str,
    width: int,
    height: int,
    color_scheme: str,
    wait_ms: int,
    timeout_sec: int,
    enriched_path: str,
) -> dict[str, Any]:
    cmd = [
        chrome_bin,
        "--headless=new",
        "--disable-gpu",
        "--no-first-run",
        "--no-default-browser-check",
        "--hide-scrollbars",
        "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE localhost, EXCLUDE 127.0.0.1, EXCLUDE ::1",
        f"--window-size={width},{height}",
        f"--virtual-time-budget={max(1500, wait_ms + 1000)}",
        f"--screenshot={out_path}",
    ]
    if color_scheme == "dark":
        cmd.append("--force-dark-mode")
    cmd.append(url)
    env = os.environ.copy()
    env["PATH"] = enriched_path
    try:
        proc = subprocess.run(
            cmd,
            cwd=os.path.dirname(out_path),
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout_sec + 5,
            check=False,
        )
    except subprocess.TimeoutExpired:
        Path(out_path).unlink(missing_ok=True)
        return {
            "ok": False,
            "engine": "chrome_headless",
            "error": f"Headless Chrome screenshot timed out after {timeout_sec + 5}s.",
        }
    if proc.returncode != 0 or not os.path.isfile(out_path) or os.path.getsize(out_path) <= 0:
        Path(out_path).unlink(missing_ok=True)
        return {
            "ok": False,
            "engine": "chrome_headless",
            "error": (proc.stderr or proc.stdout or f"Headless Chrome exited with code {proc.returncode}").strip()[:2000],
        }
    return {
        "ok": True,
        "engine": "chrome_headless",
        "note": (
            "Captured via headless Chrome fallback. Install Playwright (`npm i -D playwright`) in project_dir "
            "to also capture console_errors, page_errors, failed_requests, and broken_images."
        ),
    }


def _encode_screenshot_payload(
    out_path: str,
    *,
    max_dimension: int,
    return_image: bool,
) -> dict[str, Any]:
    orig_size = os.path.getsize(out_path)
    if orig_size <= 0:
        raise ValueError("Captured screenshot file is empty.")
    if orig_size > MAX_READ_FILE_BYTES:
        raise ValueError(f"Captured screenshot exceeds max size ({orig_size} > {MAX_READ_FILE_BYTES} bytes).")
    raw_bytes = Path(out_path).read_bytes()
    mime_type, orig_w, orig_h = _verify_image_magic_and_dimensions(raw_bytes, ".png")
    out_bytes, out_w, out_h, resized = _maybe_resize_image_with_sips(
        out_path, raw_bytes, ".png", orig_w, orig_h, max_dimension
    )
    payload: dict[str, Any] = {
        "screenshot_path": out_path,
        "storage": "managed_temp",
        "mime_type": mime_type,
        "width": out_w,
        "height": out_h,
        "original_width": orig_w,
        "original_height": orig_h,
        "original_size_bytes": orig_size,
        "returned_size_bytes": len(out_bytes),
        "resized": resized,
    }
    if return_image:
        b64 = base64.b64encode(out_bytes).decode("ascii")
        payload["_mcp_content"] = [{"type": "image", "data": b64, "mimeType": mime_type}]
    return payload


def _handle_web_screenshot(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    url = validate_localhost_url(str(args.get("url") or ""))
    width, height, preset = resolve_viewport(args)
    full_page = bool(args.get("full_page", False))
    color_scheme = str(args.get("color_scheme") or "light").strip().lower()
    if color_scheme not in {"light", "dark"}:
        raise ValueError("'color_scheme' must be 'light' or 'dark'.")
    wait_ms = max(0, min(int(args.get("wait_ms", 500)), 10_000))
    timeout_sec = max(5, min(int(args.get("timeout_sec", 25)), 60))
    raw_max_dim = int(args.get("max_dimension", 1280))
    max_dimension = 0 if raw_max_dim <= 0 else max(64, min(raw_max_dim, 2048))
    return_image = bool(args.get("return_image", True))

    project_dir: str | None = None
    if args.get("project_dir"):
        project_dir = ctx.guard.resolve_dir(str(args["project_dir"]))

    state_dir = ctx.config.audit_log_path.parent
    out_path = _prepare_managed_output_path(state_dir)
    enriched_path = build_macos_path(ctx.config.extra_paths)

    capture_res: dict[str, Any] | None = None
    node_bin = shutil.which("node", path=enriched_path)
    pw_paths = _has_playwright_package(project_dir)
    if node_bin and pw_paths:
        capture_res = _capture_with_playwright(
            node_bin=node_bin,
            require_paths=pw_paths,
            url=url,
            out_path=out_path,
            width=width,
            height=height,
            full_page=full_page,
            color_scheme=color_scheme,
            wait_ms=wait_ms,
            timeout_sec=timeout_sec,
            enriched_path=enriched_path,
        )

    if capture_res is None:
        chrome_bin = _find_chrome_binary(enriched_path)
        if not chrome_bin:
            return {
                "ok": False,
                "url": url,
                "error": (
                    "Neither Playwright (in project_dir/node_modules) nor headless Chrome/Chromium was found. "
                    "Install Google Chrome on macOS or run `npm i -D playwright` in your web project."
                ),
            }
        capture_res = _capture_with_chrome(
            chrome_bin=chrome_bin,
            url=url,
            out_path=out_path,
            width=width,
            height=height,
            color_scheme=color_scheme,
            wait_ms=wait_ms,
            timeout_sec=timeout_sec,
            enriched_path=enriched_path,
        )

    if not capture_res.get("ok") or not os.path.isfile(out_path):
        return {
            "ok": False,
            "url": url,
            "viewport": {"preset": preset, "width": width, "height": height},
            **{k: v for k, v in capture_res.items() if k != "ok"},
        }

    img_payload = _encode_screenshot_payload(
        out_path,
        max_dimension=max_dimension,
        return_image=return_image,
    )
    visual_stamped = False
    if project_dir:
        try:
            fp = compute_workspace_fingerprint(project_dir, ctx.runner)
            QualityGateStore(state_dir=state_dir).record(
                project_dir=project_dir,
                kind="visual_verified",
                fingerprint=fp["fingerprint"],
                passed=True,
                detail=f"web_screenshot {url} ({width}x{height}, {color_scheme})",
            )
            visual_stamped = True
        except Exception:
            visual_stamped = False
    return {
        "ok": True,
        "url": url,
        "viewport": {"preset": preset, "width": width, "height": height},
        "full_page": full_page,
        "color_scheme": color_scheme,
        "visual_verified_stamped": visual_stamped,
        **capture_res,
        **img_payload,
    }


def register(registry: Registry) -> None:
    registry.register_tool(
        name="web_screenshot",
        description=(
            "Capture a headless screenshot of a local web dev server (strictly localhost / 127.0.0.1 / ::1 only) "
            "and return it directly as an MCP image block (plus console errors, page errors, failed 4xx/5xx requests, "
            "and broken <img> tags when Playwright is installed in project_dir; falls back to macOS headless Chrome). "
            "Saves captures in CodeLeash's managed temp directory so git status stays clean."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "url": {
                    "type": "string",
                    "description": "Localhost dev server URL (http://localhost:... or http://127.0.0.1:...). External hosts are blocked.",
                },
                "project_dir": {
                    "type": "string",
                    "description": "Optional approved project folder used to detect repo-local Playwright for rich console/network/broken-image diagnostics.",
                },
                "viewport": {
                    "type": "string",
                    "enum": ["desktop", "mobile", "tablet"],
                    "default": "desktop",
                    "description": "Viewport preset: desktop (1440x900), mobile (390x844), or tablet (768x1024).",
                },
                "width": {"type": "integer", "description": "Optional custom viewport width (320-2560)."},
                "height": {"type": "integer", "description": "Optional custom viewport height (320-2560)."},
                "full_page": {"type": "boolean", "default": False, "description": "Capture full scrollable page (Playwright)."},
                "color_scheme": {
                    "type": "string",
                    "enum": ["light", "dark"],
                    "default": "light",
                    "description": "Preferred color scheme ('light' or 'dark').",
                },
                "wait_ms": {"type": "integer", "default": 500, "description": "Extra settle time in ms after page load (0-10000)."},
                "timeout_sec": {"type": "integer", "default": 25, "description": "Capture timeout in seconds (5-60)."},
                "max_dimension": {
                    "type": "integer",
                    "default": 1280,
                    "description": "Max pixel dimension for returned MCP image block (64-2048; 0 disables resizing).",
                },
                "return_image": {
                    "type": "boolean",
                    "default": True,
                    "description": "Include the captured PNG inline as an MCP image content block.",
                },
            },
            "required": ["url"],
        },
        annotations={"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
        handler=_handle_web_screenshot,
    )
