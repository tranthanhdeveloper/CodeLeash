"""Configuration, macOS PATH enrichment, LaunchAgent token, fail-closed RootGuard, and secret redaction."""

from __future__ import annotations

import glob
import json
import os
import re
import secrets
import sqlite3
import subprocess
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional, Sequence

from .stacks import merged_ignored_dirs

DEFAULT_CONFIG_PATH = Path.home() / ".config" / "codeleash" / "config.json"
LEGACY_CONFIG_PATHS = (
    Path.home() / ".config" / "local-dev-mcp" / "config.json",
    Path.home() / ".config" / "local-verify-mcp" / "allowed_roots.json",
)
LEGACY_CONFIG_PATH = LEGACY_CONFIG_PATHS[0]
DEFAULT_AUDIT_PATH = Path.home() / ".local" / "state" / "codeleash" / "audit.jsonl"
DEFAULT_AGENT_TOKEN_PATH = Path.home() / ".config" / "codeleash" / "agent.token"
LEGACY_AGENT_TOKEN_PATH = Path.home() / ".config" / "local-dev-mcp" / "agent.token"
DEFAULT_AGENT_HOST = "127.0.0.1"
DEFAULT_AGENT_PORT = 47821

DEFAULT_TIMEOUT_SEC = 180
MAX_TIMEOUT_SEC = 900
MAX_OUTPUT_CHARS = 28_000
MAX_READ_FILE_LINES = 400
MAX_READ_FILE_BYTES = 5 * 1024 * 1024  # 5 MB guard against reading huge logs/dumps
MAX_CONCURRENT_SERVICES = 5
LIFECYCLE_GATE_MODES = frozenset({"off", "tiered", "strict"})
SUBAGENT_REVIEW_GATE_MODES = frozenset({"off", "on"})
SANDBOX_MODES = frozenset({"off", "on"})

IGNORED_DIRS = frozenset({
    ".git",
    ".worktrees",
    "node_modules",
    ".next",
    ".nuxt",
    "dist",
    "build",
    ".build",
    "DerivedData",
    "Pods",
    ".swiftpm",
    "__pycache__",
    ".venv",
    "venv",
    "target",
    "coverage",
    ".turbo",
    ".cache",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "htmlcov",
    ".tox",
    ".eggs",
}) | merged_ignored_dirs()

BLOCKED_FILE_PATTERNS = (
    re.compile(r"(^|/)\.env(\..+)?$", re.IGNORECASE),
    re.compile(r"\.(pem|key|p12|pfx|mobileprovision|jks|keystore)$", re.IGNORECASE),
    re.compile(r"(^|/)(id_rsa|id_ed25519|secrets?\.(json|ya?ml))$", re.IGNORECASE),
)

SECRET_PATTERNS = (
    re.compile(r"(gh[pousr]_[A-Za-z0-9_]{20,})"),
    re.compile(r"(sk-[A-Za-z0-9_-]{20,})"),
    re.compile(r"(AIza[0-9A-Za-z_-]{30,})"),
    re.compile(r"(xox[baprs]-[A-Za-z0-9-]{10,})"),
    re.compile(r"(AKIA[0-9A-Z]{16})"),
    re.compile(r"(Bearer\s+[A-Za-z0-9._-]{20,})", re.IGNORECASE),
    re.compile(
        r"((?:API_KEY|SECRET|TOKEN|PASSWORD|PASSWD|PRIVATE_KEY|DATABASE_URL)\s*[:=]\s*['\"]?[^\s'\",;]{8,})",
        re.IGNORECASE,
    ),
)


@dataclass
class ServerConfig:
    allowed_roots: list[str] = field(default_factory=list)
    developer_dir: Optional[str] = None
    extra_paths: list[str] = field(default_factory=list)
    audit_log_path: Path = DEFAULT_AUDIT_PATH
    allow_dotenv_read: bool = False
    allow_docker_exec: bool = True
    allow_docker_compose_down_volumes: bool = False
    max_timeout_sec: int = MAX_TIMEOUT_SEC
    max_concurrent_services: int = MAX_CONCURRENT_SERVICES
    config_path: Path = DEFAULT_CONFIG_PATH
    agent_host: str = DEFAULT_AGENT_HOST
    agent_port: int = DEFAULT_AGENT_PORT
    agent_token_path: Path = DEFAULT_AGENT_TOKEN_PATH
    agent_mode: str = "auto"  # "auto" | "always" | "off"
    hot_reload: bool = False
    cli_roots: list[str] = field(default_factory=list)
    lifecycle_gate: str = "off"  # "off" | "tiered" | "strict" (load_config defaults to "tiered")
    lifecycle_gate_overrides: dict[str, str] = field(default_factory=dict)
    subagent_review_gate: str = "off"  # "off" | "on" (load_config defaults to "on" for all repos)
    subagent_review_gate_overrides: dict[str, str] = field(default_factory=dict)
    sandbox_mode: str = "off"  # "off" | "on" (macOS Seatbelt sandbox for local build/test commands)
    sandbox_mode_overrides: dict[str, str] = field(default_factory=dict)
    tool_profile: str = "full"  # "full" | "minimal" | "web" | "apple" | "backend" | "auto"
    enabled_toolsets: list[str] = field(default_factory=list)
    workflow_phase: str = "all"  # "all" | "plan" | "execute" | "review"
    lock_phase: bool = False

    @property
    def agent_url(self) -> str:
        return f"http://{self.agent_host}:{self.agent_port}"

    def _resolve_override(self, overrides: dict[str, str], project_dir: str | None) -> str | None:
        if not project_dir or not overrides:
            return None
        norm = os.path.realpath(os.path.expanduser(project_dir))
        canonical = canonical_repo_dir(project_dir, self.allowed_roots)
        for key in (norm, project_dir, canonical):
            val = overrides.get(key)
            if isinstance(val, str):
                return val
        return None

    def lifecycle_gate_for(self, project_dir: str | None = None) -> str:
        """Resolve effective lifecycle gate mode for a project_dir (per-repo override > global)."""
        override = self._resolve_override(self.lifecycle_gate_overrides, project_dir)
        if override is not None and override.lower() in LIFECYCLE_GATE_MODES:
            return override.lower()
        mode = str(self.lifecycle_gate or "off").strip().lower()
        return mode if mode in LIFECYCLE_GATE_MODES else "off"

    def subagent_review_gate_for(self, project_dir: str | None = None) -> str:
        """Resolve effective subagent code review gate mode for a project_dir (per-repo override > global)."""
        override = self._resolve_override(self.subagent_review_gate_overrides, project_dir)
        if override is not None and override.lower() in SUBAGENT_REVIEW_GATE_MODES:
            return override.lower()
        mode = str(self.subagent_review_gate or "off").strip().lower()
        return mode if mode in SUBAGENT_REVIEW_GATE_MODES else "off"

    def sandbox_mode_for(self, project_dir: str | None = None) -> str:
        """Resolve effective macOS Seatbelt sandbox mode for a project_dir (per-repo override > global)."""
        override = self._resolve_override(self.sandbox_mode_overrides, project_dir)
        if override is not None and override.lower() in SANDBOX_MODES:
            return override.lower()
        mode = str(self.sandbox_mode or "off").strip().lower()
        return mode if mode in SANDBOX_MODES else "off"


_WORKTREE_SUBDIR_RE = re.compile(
    r"^(.+?)/(?:\.worktrees|\.(?:claude|cursor|git)/worktrees)/[^/]+(?:/.*)?$"
)


def canonical_repo_dir(
    project_dir: str,
    allowed_roots: Sequence[str] | None = None,
) -> str:
    """Resolve a project or worktree path (existing or deleted) back to its canonical main repo root."""
    raw = str(project_dir or "").strip()
    if not raw:
        return ""
    norm = os.path.realpath(os.path.expanduser(raw))

    # 1) Strip managed/IDE worktree path segments (works even for already-deleted worktrees)
    m = _WORKTREE_SUBDIR_RE.match(norm.replace("\\", "/"))
    if m:
        norm = os.path.realpath(m.group(1))
    else:
        # 2) For external linked git worktrees still on disk, follow the `.git` file gitdir pointer
        git_pointer = os.path.join(norm, ".git")
        if os.path.isfile(git_pointer):
            try:
                with open(git_pointer, "r", encoding="utf-8", errors="ignore") as fh:
                    first = fh.readline().strip()
                if first.lower().startswith("gitdir:"):
                    gdir = first.split(":", 1)[1].strip()
                    if not os.path.isabs(gdir):
                        gdir = os.path.normpath(os.path.join(norm, gdir))
                    gdir = os.path.realpath(gdir)
                    gm = _WORKTREE_SUBDIR_RE.match(gdir.replace("\\", "/"))
                    if gm:
                        norm = os.path.realpath(gm.group(1))
            except OSError:
                pass

    # 3) Longest-prefix match against approved roots so any nested worktree/subdir collapses cleanly
    if allowed_roots:
        norm_roots = sorted(
            {os.path.realpath(os.path.expanduser(r)) for r in allowed_roots if r},
            key=len,
            reverse=True,
        )
        for root in norm_roots:
            if norm == root or norm.startswith(root + os.sep):
                return root

    return norm


def redact_secrets(text: str) -> str:
    """Mask common tokens, API keys, and credential assignments."""
    for pat in SECRET_PATTERNS:
        text = pat.sub("[REDACTED]", text)
    return text


def truncate_output(text: str, limit: int = MAX_OUTPUT_CHARS) -> str:
    """Redact secrets and truncate long output while keeping head + tail."""
    text = redact_secrets(text)
    if len(text) <= limit:
        return text
    head = limit // 3
    tail = limit - head - 80
    omitted = len(text) - head - tail
    return f"{text[:head]}\n\n... [{omitted} chars omitted] ...\n\n{text[-tail:]}"


def is_blocked_sensitive_path(path: str) -> bool:
    """Return True if path matches .env, private keys, or secret config patterns."""
    norm = path.replace("\\", "/")
    return any(pat.search(norm) for pat in BLOCKED_FILE_PATTERNS)


def assert_safe_value(value: str, label: str, *, allow_leading_dash: bool = False) -> str:
    """Reject empty values, null bytes, newlines, or option-injection leading dashes."""
    if not value or not isinstance(value, str):
        raise ValueError(f"Missing or invalid {label}.")
    if any(ch in value for ch in ("\x00", "\n", "\r")):
        raise ValueError(f"Control characters are not allowed in {label}.")
    if not allow_leading_dash and value.startswith("-"):
        raise ValueError(f"Invalid {label}: cannot start with '-'.")
    return value


def read_agent_token(token_path: Path) -> Optional[str]:
    """Read local LaunchAgent bearer token if present."""
    try:
        if token_path.is_file():
            val = token_path.read_text(encoding="utf-8").strip()
            return val or None
    except Exception:
        pass
    return None


def get_or_create_agent_token(token_path: Path) -> str:
    """Read or create a 256-bit random token stored with 0600 permissions."""
    existing = read_agent_token(token_path)
    if existing:
        return existing
    token_path.parent.mkdir(parents=True, exist_ok=True)
    token = secrets.token_hex(32)
    token_path.write_text(token + "\n", encoding="utf-8")
    try:
        os.chmod(token_path, 0o600)
    except OSError:
        pass
    return token


_JAVA_HOME_LOCK = threading.Lock()
_JAVA_HOME_CHECKED = False
_JAVA_HOME_CACHE: Optional[str] = None
_MACOS_SSL_CERT_FILE = "/etc/ssl/cert.pem"


def detect_ssl_cert_file() -> Optional[str]:
    """Resolve system CA bundle path so Go/gh CLI inside LaunchAgent avoids OSStatus -26276 TLS errors."""
    existing = (os.environ.get("SSL_CERT_FILE") or "").strip()
    if existing and os.path.isfile(existing):
        return existing
    if os.path.isfile(_MACOS_SSL_CERT_FILE):
        return _MACOS_SSL_CERT_FILE
    return None


def detect_java_home(*, force_refresh: bool = False) -> Optional[str]:
    """Resolve a valid macOS JAVA_HOME for Gradle/Maven/JVM subprocesses (cached)."""
    global _JAVA_HOME_CHECKED, _JAVA_HOME_CACHE

    env_java = (os.environ.get("JAVA_HOME") or "").strip()
    if env_java and os.path.isdir(env_java):
        return env_java

    with _JAVA_HOME_LOCK:
        if _JAVA_HOME_CHECKED and not force_refresh:
            return _JAVA_HOME_CACHE

        home = Path.home()
        candidates: list[str] = [
            "/opt/homebrew/opt/openjdk/libexec/openjdk.jdk/Contents/Home",
            *sorted(glob.glob("/opt/homebrew/opt/openjdk@*/libexec/openjdk.jdk/Contents/Home"), reverse=True),
            "/usr/local/opt/openjdk/libexec/openjdk.jdk/Contents/Home",
            *sorted(glob.glob("/usr/local/opt/openjdk@*/libexec/openjdk.jdk/Contents/Home"), reverse=True),
            *sorted(glob.glob("/Library/Java/JavaVirtualMachines/*/Contents/Home"), reverse=True),
            *sorted(glob.glob(str(home / "Library" / "Java" / "JavaVirtualMachines" / "*" / "Contents" / "Home")), reverse=True),
        ]
        for cand in candidates:
            if cand and os.path.isdir(cand):
                _JAVA_HOME_CACHE = cand
                _JAVA_HOME_CHECKED = True
                return cand

        java_home_bin = "/usr/libexec/java_home"
        if os.path.isfile(java_home_bin) and os.access(java_home_bin, os.X_OK):
            try:
                proc = subprocess.run(
                    [java_home_bin],
                    capture_output=True,
                    text=True,
                    timeout=2,
                    check=False,
                )
                out = (proc.stdout or "").strip()
                if proc.returncode == 0 and out and os.path.isdir(out):
                    _JAVA_HOME_CACHE = out
                    _JAVA_HOME_CHECKED = True
                    return out
            except Exception:
                pass

        _JAVA_HOME_CACHE = None
        _JAVA_HOME_CHECKED = True
        return None


def build_runtime_env_overrides() -> dict[str, str]:
    """Return runtime env overrides (SSL_CERT_FILE, JAVA_HOME) needed by LaunchAgent and local subprocesses."""
    overrides: dict[str, str] = {}
    ssl_cert = detect_ssl_cert_file()
    if ssl_cert:
        overrides["SSL_CERT_FILE"] = ssl_cert
    java_home = detect_java_home()
    if java_home:
        overrides["JAVA_HOME"] = java_home
    return overrides


BLOCKED_EXTRA_ENV_KEYS: frozenset[str] = frozenset({
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "PYTHONSTARTUP",
    "PYTHONINSPECT",
    "NODE_OPTIONS",
    "BASH_ENV",
    "ENV",
    "GIT_SSH_COMMAND",
    "GIT_EXEC_PATH",
    "GIT_EXTERNAL_DIFF",
    "PROMPT_COMMAND",
})
BLOCKED_EXTRA_ENV_PREFIXES: tuple[str, ...] = ("DYLD_",)


def sanitize_extra_env(
    extra_env: Optional[dict[str, str]],
    *,
    guard: Optional[RootGuard] = None,
    cwd: Optional[str] = None,
) -> dict[str, str]:
    """Validate and return a safe copy of extra_env, blocking loader/command hijack variables."""
    if not extra_env:
        return {}
    if not isinstance(extra_env, dict):
        raise ValueError("'extra_env' must be a dict of string key/value pairs.")
    clean: dict[str, str] = {}
    for raw_k, raw_v in extra_env.items():
        if not isinstance(raw_k, str) or not isinstance(raw_v, str):
            raise ValueError("'extra_env' keys and values must be strings.")
        if "\x00" in raw_k or "\x00" in raw_v:
            raise ValueError("Null byte not allowed in 'extra_env'.")
        upper_k = raw_k.strip().upper()
        if not upper_k:
            raise ValueError("Empty environment variable name is not allowed.")
        if upper_k in BLOCKED_EXTRA_ENV_KEYS or upper_k.startswith(BLOCKED_EXTRA_ENV_PREFIXES):
            raise PermissionError(
                f"Environment variable '{raw_k}' is blocked by security policy "
                "(cannot override dynamic loader or covert command execution)."
            )
        if upper_k == "PYTHONPATH" and guard is not None:
            raw_parts = raw_v.split(os.pathsep) if raw_v else []
            for part in raw_parts:
                entry = part.strip()
                if not entry:
                    if not cwd:
                        raise PermissionError(
                            "Empty PYTHONPATH segment cannot be validated without cwd."
                        )
                    guard.ensure_within_roots(os.path.realpath(cwd))
                    continue
                expanded = os.path.expanduser(entry)
                if not os.path.isabs(expanded):
                    if not cwd:
                        raise PermissionError(
                            f"Relative PYTHONPATH entry '{entry}' cannot be validated without cwd."
                        )
                    expanded = os.path.join(cwd, expanded)
                guard.ensure_within_roots(os.path.realpath(expanded))
        clean[raw_k] = raw_v
    return clean


def build_runtime_env(
    config: ServerConfig,
    *,
    use_xcode_env: bool = False,
    extra_env: Optional[dict[str, str]] = None,
) -> dict[str, str]:
    """Build enriched subprocess environment with macOS PATH, SSL_CERT_FILE, JAVA_HOME, and optional Xcode env."""
    env = os.environ.copy()
    env["PATH"] = build_macos_path(config.extra_paths)
    for k, v in build_runtime_env_overrides().items():
        env.setdefault(k, v)
    if use_xcode_env and config.developer_dir:
        env["DEVELOPER_DIR"] = config.developer_dir
    if extra_env:
        env.update(sanitize_extra_env(extra_env))
    return env


def build_macos_path(extra_paths: Optional[list[str]] = None) -> str:
    """Augment PATH so GUI MCP clients (Cursor/Claude Desktop/Gemini) find Homebrew, Docker, Node, nvm, bun, Java."""
    current = os.environ.get("PATH", "")
    parts = [p for p in current.split(os.pathsep) if p]
    home = Path.home()

    candidates: list[str] = list(extra_paths or [])
    java_home = detect_java_home()
    if java_home:
        candidates.append(os.path.join(java_home, "bin"))
    candidates.extend([
        "/opt/homebrew/bin",
        "/opt/homebrew/sbin",
        "/usr/local/bin",
        "/Applications/Docker.app/Contents/Resources/bin",
        str(home / ".volta" / "bin"),
        str(home / ".bun" / "bin"),
        str(home / ".local" / "bin"),
        str(home / ".cargo" / "bin"),
        str(home / ".asdf" / "shims"),
        str(home / ".mise" / "shims"),
    ])

    nvm_dir = home / ".nvm" / "versions" / "node"
    if nvm_dir.is_dir():
        versions = sorted(
            (p / "bin" for p in nvm_dir.iterdir() if (p / "bin").is_dir()),
            reverse=True,
        )
        if versions:
            candidates.append(str(versions[0]))

    seen = set(parts)
    for cand in candidates:
        expanded = os.path.expanduser(cand)
        if expanded not in seen and os.path.isdir(expanded):
            parts.append(expanded)
            seen.add(expanded)

    return os.pathsep.join(parts)


def detect_developer_dir(explicit: Optional[str] = None) -> Optional[str]:
    """Resolve full Xcode Developer directory on macOS."""
    for candidate in (
        explicit,
        os.environ.get("CODELEASH_DEVELOPER_DIR"),
        os.environ.get("MCP_DEV_DEVELOPER_DIR"),
        os.environ.get("MCP_VERIFY_DEVELOPER_DIR"),
        "/Applications/Xcode.app/Contents/Developer",
    ):
        if candidate and os.path.isdir(candidate):
            return candidate
    return None


def _load_tool_visibility_config(
    file_data: dict[str, Any],
    *,
    cli_profile: Optional[str] = None,
    cli_toolsets: Optional[list[str]] = None,
    cli_phase: Optional[str] = None,
    cli_lock_phase: Optional[bool] = None,
) -> tuple[str, list[str], str, bool]:
    """Resolve 2-axis tool visibility (stack profile/toolsets + workflow phase/lock)."""
    from .profiles import normalize_phase, normalize_profile, parse_toolset_list

    raw_profile = cli_profile or os.environ.get("CODELEASH_PROFILE") or file_data.get("tool_profile", "full")
    tool_profile = normalize_profile(raw_profile)

    raw_toolsets = (
        cli_toolsets
        if cli_toolsets is not None
        else (os.environ.get("CODELEASH_TOOLSETS") or file_data.get("enabled_toolsets") or [])
    )
    enabled_toolsets = parse_toolset_list(raw_toolsets)

    raw_phase = cli_phase or os.environ.get("CODELEASH_PHASE") or file_data.get("workflow_phase", "all")
    workflow_phase = normalize_phase(raw_phase)

    if cli_lock_phase is not None:
        lock_phase = bool(cli_lock_phase)
    else:
        env_lock = (os.environ.get("CODELEASH_LOCK_PHASE") or "").strip().lower()
        if env_lock in {"1", "true", "yes"}:
            lock_phase = True
        elif env_lock in {"0", "false", "no"}:
            lock_phase = False
        else:
            lock_phase = bool(file_data.get("lock_phase", False))

    return tool_profile, enabled_toolsets, workflow_phase, lock_phase


def load_config(
    config_path_override: Optional[str] = None,
    cli_roots: Optional[list[str]] = None,
    cli_profile: Optional[str] = None,
    cli_toolsets: Optional[list[str]] = None,
    cli_phase: Optional[str] = None,
    cli_lock_phase: Optional[bool] = None,
) -> ServerConfig:
    """Load config from env vars, config file, and optional CLI overrides."""
    cfg_path = Path(
        config_path_override
        or os.environ.get("CODELEASH_CONFIG")
        or os.environ.get("MCP_DEV_CONFIG")
        or os.environ.get("MCP_VERIFY_CONFIG")
        or str(DEFAULT_CONFIG_PATH)
    ).expanduser()

    file_data: dict[str, Any] = {}
    chosen_path = cfg_path
    if cfg_path.is_file():
        file_data = _read_json_file(cfg_path)
    elif not config_path_override:
        for legacy_path in LEGACY_CONFIG_PATHS:
            if legacy_path.is_file():
                chosen_path = legacy_path
                file_data = _read_json_file(legacy_path)
                break

    raw_roots: list[str] = []
    if cli_roots:
        raw_roots.extend(cli_roots)

    for env_key in ("CODELEASH_ALLOWED_ROOTS", "MCP_DEV_ALLOWED_ROOTS", "MCP_VERIFY_ALLOWED_ROOTS"):
        env_val = os.environ.get(env_key, "").strip()
        if env_val:
            raw_roots.extend(p.strip() for p in env_val.split(os.pathsep) if p.strip())

    file_roots = file_data.get("allowed_roots", [])
    if isinstance(file_roots, list):
        raw_roots.extend(str(p).strip() for p in file_roots if isinstance(p, str) and p.strip())

    seen: set[str] = set()
    unique_roots: list[str] = []
    for raw in raw_roots:
        resolved = os.path.realpath(os.path.expanduser(raw))
        if resolved not in seen and os.path.isdir(resolved):
            seen.add(resolved)
            unique_roots.append(resolved)

    extra_paths = file_data.get("extra_paths", [])
    if not isinstance(extra_paths, list):
        extra_paths = []

    audit_path = Path(
        os.environ.get("CODELEASH_AUDIT_LOG")
        or os.environ.get("MCP_DEV_AUDIT_LOG")
        or os.environ.get("MCP_VERIFY_AUDIT_LOG")
        or str(file_data.get("audit_log_path", DEFAULT_AUDIT_PATH))
    ).expanduser()

    agent_port = int(
        os.environ.get("CODELEASH_AGENT_PORT")
        or os.environ.get("MCP_DEV_AGENT_PORT")
        or file_data.get("agent_port", DEFAULT_AGENT_PORT)
    )
    agent_token_path = Path(
        os.environ.get("CODELEASH_AGENT_TOKEN_PATH")
        or os.environ.get("MCP_DEV_AGENT_TOKEN_PATH")
        or str(file_data.get("agent_token_path", DEFAULT_AGENT_TOKEN_PATH))
    ).expanduser()
    if (
        agent_token_path == DEFAULT_AGENT_TOKEN_PATH
        and not agent_token_path.is_file()
        and LEGACY_AGENT_TOKEN_PATH.is_file()
    ):
        agent_token_path = LEGACY_AGENT_TOKEN_PATH
    agent_mode = str(
        os.environ.get("CODELEASH_AGENT_MODE")
        or os.environ.get("MCP_DEV_AGENT_MODE")
        or file_data.get("agent_mode", "auto")
    ).lower()
    if agent_mode not in {"auto", "always", "off"}:
        agent_mode = "auto"

    env_hot_reload = (
        os.environ.get("CODELEASH_HOT_RELOAD") or os.environ.get("MCP_DEV_HOT_RELOAD") or ""
    ).strip().lower() in {"1", "true", "yes"}
    hot_reload = env_hot_reload or bool(file_data.get("hot_reload", False))

    lifecycle_gate = str(
        os.environ.get("CODELEASH_LIFECYCLE_GATE")
        or file_data.get("lifecycle_gate", "tiered")
    ).strip().lower()
    if lifecycle_gate not in LIFECYCLE_GATE_MODES:
        lifecycle_gate = "tiered"

    raw_overrides = file_data.get("lifecycle_gate_overrides")
    lifecycle_gate_overrides: dict[str, str] = {}
    if isinstance(raw_overrides, dict):
        for raw_k, raw_v in raw_overrides.items():
            if not isinstance(raw_k, str) or not isinstance(raw_v, str):
                continue
            v_norm = raw_v.strip().lower()
            if v_norm in LIFECYCLE_GATE_MODES and raw_k.strip():
                lifecycle_gate_overrides[os.path.realpath(os.path.expanduser(raw_k.strip()))] = v_norm

    subagent_review_gate = str(
        os.environ.get("CODELEASH_SUBAGENT_REVIEW_GATE")
        or file_data.get("subagent_review_gate", "on")
    ).strip().lower()
    if subagent_review_gate not in SUBAGENT_REVIEW_GATE_MODES:
        subagent_review_gate = "on"

    raw_sr_overrides = file_data.get("subagent_review_gate_overrides")
    subagent_review_gate_overrides: dict[str, str] = {}
    if isinstance(raw_sr_overrides, dict):
        for raw_k, raw_v in raw_sr_overrides.items():
            if not isinstance(raw_k, str) or not isinstance(raw_v, str):
                continue
            v_norm = raw_v.strip().lower()
            if v_norm in SUBAGENT_REVIEW_GATE_MODES and raw_k.strip():
                subagent_review_gate_overrides[os.path.realpath(os.path.expanduser(raw_k.strip()))] = v_norm

    sandbox_mode = str(
        os.environ.get("CODELEASH_SANDBOX_MODE")
        or file_data.get("sandbox_mode", "off")
    ).strip().lower()
    if sandbox_mode not in SANDBOX_MODES:
        sandbox_mode = "off"

    raw_sb_overrides = file_data.get("sandbox_mode_overrides")
    sandbox_mode_overrides: dict[str, str] = {}
    if isinstance(raw_sb_overrides, dict):
        for raw_k, raw_v in raw_sb_overrides.items():
            if not isinstance(raw_k, str) or not isinstance(raw_v, str):
                continue
            v_norm = raw_v.strip().lower()
            if v_norm in SANDBOX_MODES and raw_k.strip():
                sandbox_mode_overrides[os.path.realpath(os.path.expanduser(raw_k.strip()))] = v_norm

    tool_profile, enabled_toolsets, workflow_phase, lock_phase = _load_tool_visibility_config(
        file_data,
        cli_profile=cli_profile,
        cli_toolsets=cli_toolsets,
        cli_phase=cli_phase,
        cli_lock_phase=cli_lock_phase,
    )

    return ServerConfig(
        allowed_roots=unique_roots,
        developer_dir=detect_developer_dir(file_data.get("developer_dir")),
        extra_paths=[str(p) for p in extra_paths if isinstance(p, str) and p.strip()],
        audit_log_path=audit_path,
        allow_dotenv_read=bool(file_data.get("allow_dotenv_read", False)),
        allow_docker_exec=bool(file_data.get("allow_docker_exec", True)),
        allow_docker_compose_down_volumes=bool(file_data.get("allow_docker_compose_down_volumes", False)),
        max_timeout_sec=int(file_data.get("max_timeout_sec", MAX_TIMEOUT_SEC)),
        max_concurrent_services=int(file_data.get("max_concurrent_services", MAX_CONCURRENT_SERVICES)),
        config_path=chosen_path,
        agent_host=DEFAULT_AGENT_HOST,
        agent_port=agent_port,
        agent_token_path=agent_token_path,
        agent_mode=agent_mode,
        hot_reload=hot_reload,
        cli_roots=list(cli_roots or []),
        lifecycle_gate=lifecycle_gate,
        lifecycle_gate_overrides=lifecycle_gate_overrides,
        subagent_review_gate=subagent_review_gate,
        subagent_review_gate_overrides=subagent_review_gate_overrides,
        sandbox_mode=sandbox_mode,
        sandbox_mode_overrides=sandbox_mode_overrides,
        tool_profile=tool_profile,
        enabled_toolsets=enabled_toolsets,
        workflow_phase=workflow_phase,
        lock_phase=lock_phase,
    )


def _read_json_file(path: Path) -> dict[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, list):
            return {"allowed_roots": data}
        if isinstance(data, dict):
            return data
    except Exception:
        pass
    return {}


class RootGuard:
    """Fail-closed filesystem boundary enforcement for approved folders."""

    def __init__(self, config: ServerConfig) -> None:
        self.config = config

    def roots(self) -> list[str]:
        return list(self.config.allowed_roots)

    def ensure_within_roots(self, candidate: str) -> str:
        roots = self.config.allowed_roots
        if not roots:
            raise PermissionError(
                "No approved folders configured. Set MCP_DEV_ALLOWED_ROOTS "
                f"or create {self.config.config_path}."
            )
        for root in roots:
            try:
                if os.path.commonpath([candidate, root]) == root:
                    return candidate
            except ValueError:
                continue
        raise PermissionError(f"Path '{candidate}' is outside approved folders: {roots}")

    def resolve_dir(self, raw_path: str) -> str:
        if not raw_path or not isinstance(raw_path, str):
            raise ValueError("Missing required parameter: project_dir.")
        candidate = os.path.realpath(os.path.expanduser(raw_path))
        if not os.path.isdir(candidate):
            raise ValueError(f"Directory does not exist: {raw_path}")
        return self.ensure_within_roots(candidate)

    def resolve_path_entry(self, raw_path: str, *, base_dir: Optional[str] = None) -> str:
        """Resolve an existing file or directory bundle (e.g. .xcodeproj / .xcworkspace) inside roots."""
        if not raw_path or not isinstance(raw_path, str):
            raise ValueError("Missing required path.")
        expanded = os.path.expanduser(raw_path)
        if base_dir and not os.path.isabs(expanded):
            expanded = os.path.join(base_dir, expanded)
        candidate = os.path.realpath(expanded)
        self.ensure_within_roots(candidate)
        if not os.path.exists(candidate):
            raise ValueError(f"Path does not exist: {raw_path}")
        return candidate

    def resolve_file(self, raw_path: str, *, base_dir: Optional[str] = None, check_blocked: bool = True) -> str:
        if not raw_path or not isinstance(raw_path, str):
            raise ValueError("Missing required file path.")
        expanded = os.path.expanduser(raw_path)
        if base_dir and not os.path.isabs(expanded):
            expanded = os.path.join(base_dir, expanded)
        candidate = os.path.realpath(expanded)
        self.ensure_within_roots(candidate)
        if not os.path.isfile(candidate):
            raise ValueError(f"File does not exist: {raw_path}")
        if check_blocked and not self.config.allow_dotenv_read and is_blocked_sensitive_path(candidate):
            raise PermissionError(
                f"Reading sensitive file '{os.path.basename(candidate)}' is blocked by default."
            )
        return candidate

    def resolve_new_file(self, raw_path: str, *, base_dir: str) -> str:
        """Resolve a target output file path (which may not exist yet) inside approved roots."""
        if not raw_path or not isinstance(raw_path, str):
            raise ValueError("Missing required output file path.")
        expanded = os.path.expanduser(raw_path)
        if not os.path.isabs(expanded):
            expanded = os.path.join(base_dir, expanded)
        candidate = os.path.realpath(expanded)
        return self.ensure_within_roots(candidate)

    @staticmethod
    def _extract_arg_path_candidates(raw: str) -> list[str]:
        """Extract potential path payloads from plain args and attached short/long CLI flags."""
        if not raw.startswith("-"):
            return [raw]
        candidates: list[str] = []
        if "=" in raw:
            val = raw.split("=", 1)[1]
            if (
                os.pathsep in val
                and not val.startswith(("http://", "https://"))
                and not val.lower().startswith("file://")
            ):
                for seg in val.split(os.pathsep):
                    if seg and seg not in candidates:
                        candidates.append(seg)
            else:
                candidates.append(val)
        elif raw.startswith("--"):
            m = re.search(r"(/|~|\.\.(?:/|$))", raw[2:])
            if m:
                candidates.append(raw[2 + m.start() :])
        elif len(raw) >= 3 and raw[1].isalpha():
            candidates.append(raw[2:])
        if ".." in raw:
            m_dot = re.search(r"(\.\.(?:/.*)?)$", raw)
            if m_dot and m_dot.group(1) not in candidates:
                candidates.append(m_dot.group(1))
        return candidates

    def validate_args(self, args: list[str], cwd: str) -> list[str]:
        """Ensure command arguments don't contain path escapes outside approved roots."""
        clean: list[str] = []
        for raw in args:
            if not isinstance(raw, str):
                raise ValueError("All command arguments must be strings.")
            if "\x00" in raw:
                raise ValueError("Null byte not allowed in arguments.")
            for candidate in self._extract_arg_path_candidates(raw):
                if not candidate:
                    continue
                if candidate == "/dev/null" or candidate.startswith(("http://", "https://")):
                    continue
                if candidate.lower().startswith("file://"):
                    file_path = candidate[7:]
                    if file_path.startswith("localhost/"):
                        file_path = file_path[len("localhost") :]
                    self.ensure_within_roots(os.path.realpath(file_path))
                    continue
                if (
                    candidate.startswith("~")
                    or candidate.startswith("/")
                    or ".." in Path(candidate).parts
                ):
                    expanded = os.path.expanduser(candidate)
                    resolved = os.path.realpath(
                        expanded if os.path.isabs(expanded) else os.path.join(cwd, expanded)
                    )
                    self.ensure_within_roots(resolved)
            clean.append(raw)
        return clean


_SQLITE_INIT_LOCK = threading.Lock()
_INITIALIZED_SQLITE_DBS: set[str] = set()


def open_sqlite_wal(
    db_path: Path,
    schema_sql: str,
    *,
    timeout: float = 10.0,
    busy_timeout_ms: int = 10000,
) -> sqlite3.Connection:
    """Open a WAL-mode SQLite connection, running WAL + schema DDL once per db_path."""
    db_key = str(db_path.resolve())
    if db_key not in _INITIALIZED_SQLITE_DBS or not db_path.is_file():
        with _SQLITE_INIT_LOCK:
            if db_key not in _INITIALIZED_SQLITE_DBS or not db_path.is_file():
                db_path.parent.mkdir(parents=True, exist_ok=True)
                init_conn = sqlite3.connect(str(db_path), timeout=timeout)
                try:
                    init_conn.execute(f"PRAGMA busy_timeout={int(busy_timeout_ms)}")
                    init_conn.execute("PRAGMA journal_mode=WAL")
                    init_conn.execute("PRAGMA synchronous=NORMAL")
                    init_conn.executescript(schema_sql)
                    init_conn.commit()
                finally:
                    init_conn.close()
                _INITIALIZED_SQLITE_DBS.add(db_key)
    conn = sqlite3.connect(str(db_path), timeout=timeout)
    conn.row_factory = sqlite3.Row
    conn.execute(f"PRAGMA busy_timeout={int(busy_timeout_ms)}")
    return conn
