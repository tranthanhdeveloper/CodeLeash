"""Zero-dependency SQLite incremental symbol, import, and duplicate code indexer."""

from __future__ import annotations

import ast
import hashlib
import os
import re
import sqlite3
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .config import IGNORED_DIRS, is_blocked_sensitive_path

DEFAULT_INDEX_DIR = Path.home() / ".local" / "state" / "local-dev-mcp" / "indexes"

MAX_INDEX_FILE_BYTES = 512 * 1024  # 512 KB per source file

LANGUAGE_BY_EXT: dict[str, str] = {
    ".py": "python",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".js": "javascript",
    ".jsx": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".vue": "typescript",
    ".svelte": "typescript",
    ".swift": "swift",
    ".go": "go",
    ".rs": "rust",
    ".java": "java",
    ".kt": "kotlin",
    ".kts": "kotlin",
    ".dart": "dart",
    ".cs": "csharp",
    ".php": "php",
}

DEFAULT_REUSABLE_PATHS = (
    "src/shared",
    "src/utils",
    "src/common",
    "src/core",
    "src/lib",
    "src/helpers",
    "src/hooks",
    "shared",
    "utils",
    "common",
    "core",
    "lib",
    "helpers",
)


@dataclass
class SymbolRecord:
    rel_path: str
    language: str
    kind: str
    name: str
    signature: str
    start_line: int
    end_line: int
    exported: bool
    doc: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "file": self.rel_path,
            "language": self.language,
            "kind": self.kind,
            "name": self.name,
            "signature": self.signature,
            "start_line": self.start_line,
            "end_line": self.end_line,
            "exported": self.exported,
            "doc": self.doc,
        }


def detect_language(rel_path: str) -> str | None:
    ext = Path(rel_path).suffix.lower()
    return LANGUAGE_BY_EXT.get(ext)


def _clean_doc(raw: str | None) -> str:
    if not raw:
        return ""
    for line in raw.splitlines():
        cleaned = line.strip().lstrip("/*# ").rstrip("*/ ").strip()
        if cleaned:
            return cleaned[:160]
    return ""


def _parse_python(rel_path: str, source: str) -> tuple[list[SymbolRecord], list[str]]:
    symbols: list[SymbolRecord] = []
    imports: list[str] = []
    try:
        tree = ast.parse(source, filename=rel_path)
    except SyntaxError:
        return symbols, imports

    explicit_all: set[str] | None = None
    for node in tree.body:
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id == "__all__":
                    if isinstance(node.value, (ast.List, ast.Tuple, ast.Set)):
                        explicit_all = {
                            elt.value
                            for elt in node.value.elts
                            if isinstance(elt, ast.Constant) and isinstance(elt.value, str)
                        }
        elif isinstance(node, ast.Import):
            for alias in node.names:
                imports.append(alias.name)
        elif isinstance(node, ast.ImportFrom):
            prefix = "." * node.level
            mod = node.module or ""
            imports.append(f"{prefix}{mod}")

    def _is_exported(name: str) -> bool:
        if explicit_all is not None:
            return name in explicit_all
        return not name.startswith("_")

    def _fn_sig(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> str:
        prefix = "async def " if isinstance(fn, ast.AsyncFunctionDef) else "def "
        args = [a.arg for a in fn.args.posonlyargs] + [a.arg for a in fn.args.args]
        if fn.args.vararg:
            args.append(f"*{fn.args.vararg.arg}")
        args.extend(a.arg for a in fn.args.kwonlyargs)
        if fn.args.kwarg:
            args.append(f"**{fn.args.kwarg.arg}")
        ret = ""
        if fn.returns is not None:
            try:
                ret = f" -> {ast.unparse(fn.returns)}"
            except Exception:
                ret = ""
        return f"{prefix}{fn.name}({', '.join(args)}){ret}"[:200]

    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            symbols.append(
                SymbolRecord(
                    rel_path=rel_path,
                    language="python",
                    kind="function",
                    name=node.name,
                    signature=_fn_sig(node),
                    start_line=node.lineno,
                    end_line=getattr(node, "end_lineno", node.lineno) or node.lineno,
                    exported=_is_exported(node.name),
                    doc=_clean_doc(ast.get_docstring(node)),
                )
            )
        elif isinstance(node, ast.ClassDef):
            bases = []
            for b in node.bases:
                try:
                    bases.append(ast.unparse(b))
                except Exception:
                    pass
            base_str = f"({', '.join(bases)})" if bases else ""
            symbols.append(
                SymbolRecord(
                    rel_path=rel_path,
                    language="python",
                    kind="class",
                    name=node.name,
                    signature=f"class {node.name}{base_str}"[:200],
                    start_line=node.lineno,
                    end_line=getattr(node, "end_lineno", node.lineno) or node.lineno,
                    exported=_is_exported(node.name),
                    doc=_clean_doc(ast.get_docstring(node)),
                )
            )
            for item in node.body:
                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    symbols.append(
                        SymbolRecord(
                            rel_path=rel_path,
                            language="python",
                            kind="method",
                            name=f"{node.name}.{item.name}",
                            signature=_fn_sig(item),
                            start_line=item.lineno,
                            end_line=getattr(item, "end_lineno", item.lineno) or item.lineno,
                            exported=_is_exported(node.name) and not item.name.startswith("_"),
                            doc=_clean_doc(ast.get_docstring(item)),
                        )
                    )

    return symbols, imports


_JS_IMPORT_RE = re.compile(
    r"""(?:import\s+(?:[\s\S]*?\s+from\s+)?|require\s*\(\s*)['"]([^'"]+)['"]""",
)
_JS_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("function", re.compile(r"^\s*(export\s+(?:default\s+)?)?(?:async\s+)?function\s+([A-Za-z_$][\w$]*)\s*(\([^)]*\))")),
    ("class", re.compile(r"^\s*(export\s+(?:default\s+)?)?(?:abstract\s+)?class\s+([A-Za-z_$][\w$]*)")),
    ("interface", re.compile(r"^\s*(export\s+)?interface\s+([A-Za-z_$][\w$]*)")),
    ("type", re.compile(r"^\s*(export\s+)?type\s+([A-Za-z_$][\w$]*)\s*=")),
    (
        "function",
        re.compile(
            r"^\s*(export\s+)?const\s+([A-Za-z_$][\w$]*)\s*(?::[^=]+)?=\s*(?:async\s*)?\([^)]*\)\s*(?::[^=]+)?=>"
        ),
    ),
)


def _find_preceding_doc(lines: list[str], idx: int) -> str:
    collected: list[str] = []
    j = idx - 1
    while j >= 0 and j >= idx - 6:
        s = lines[j].strip()
        if not s:
            if collected:
                break
            j -= 1
            continue
        if s.startswith(("//", "///", "/*", "*")) or s.endswith("*/"):
            collected.append(s)
            j -= 1
            continue
        break
    collected.reverse()
    return _clean_doc("\n".join(collected))


def _estimate_block_end(lines: list[str], start_idx: int) -> int:
    depth = 0
    seen_brace = False
    max_scan = min(len(lines), start_idx + 250)
    for i in range(start_idx, max_scan):
        line = lines[i]
        opens = line.count("{")
        closes = line.count("}")
        if opens:
            seen_brace = True
        depth += opens - closes
        if seen_brace and depth <= 0:
            return i + 1
    return start_idx + 1


_SCRIPT_TAG_RE = re.compile(r"<script\b[^>]*>([\s\S]*?)</script>", re.IGNORECASE)


def _extract_sfc_script(rel_path: str, source: str) -> str:
    """Extract <script> block content for .vue / .svelte single-file components."""
    if not rel_path.lower().endswith((".vue", ".svelte")):
        return source
    blocks = _SCRIPT_TAG_RE.findall(source)
    return "\n".join(blocks) if blocks else source


def _parse_js_ts(rel_path: str, language: str, source: str) -> tuple[list[SymbolRecord], list[str]]:
    effective = _extract_sfc_script(rel_path, source)
    symbols: list[SymbolRecord] = []
    imports = sorted(set(_JS_IMPORT_RE.findall(effective)))
    lines = effective.splitlines()
    for idx, line in enumerate(lines):
        for kind, pat in _JS_PATTERNS:
            m = pat.match(line)
            if m:
                exported = bool(m.group(1))
                name = m.group(2)
                end_line = _estimate_block_end(lines, idx) if "{" in line or kind in {"function", "class", "interface"} else idx + 1
                symbols.append(
                    SymbolRecord(
                        rel_path=rel_path,
                        language=language,
                        kind=kind,
                        name=name,
                        signature=line.strip().rstrip("{").strip()[:200],
                        start_line=idx + 1,
                        end_line=end_line,
                        exported=exported,
                        doc=_find_preceding_doc(lines, idx),
                    )
                )
                break
    return symbols, imports


_SWIFT_IMPORT_RE = re.compile(r"^\s*import\s+([A-Za-z_][\w.]*)", re.MULTILINE)
_SWIFT_DECL_RE = re.compile(
    r"^\s*(?:@\w+(?:\([^)]*\))?\s+)*(?:(public|open|internal|fileprivate|private)\s+)?(?:final\s+|static\s+|class\s+|override\s+|mutating\s+)*(func|class|struct|enum|protocol|actor)\s+([A-Za-z_]\w*)"
)


def _parse_swift(rel_path: str, source: str) -> tuple[list[SymbolRecord], list[str]]:
    symbols: list[SymbolRecord] = []
    imports = sorted(set(_SWIFT_IMPORT_RE.findall(source)))
    lines = source.splitlines()
    for idx, line in enumerate(lines):
        m = _SWIFT_DECL_RE.match(line)
        if m:
            access = m.group(1) or "internal"
            kind = "function" if m.group(2) == "func" else m.group(2)
            name = m.group(3)
            exported = access not in {"private", "fileprivate"}
            symbols.append(
                SymbolRecord(
                    rel_path=rel_path,
                    language="swift",
                    kind=kind,
                    name=name,
                    signature=line.strip().rstrip("{").strip()[:200],
                    start_line=idx + 1,
                    end_line=_estimate_block_end(lines, idx),
                    exported=exported,
                    doc=_find_preceding_doc(lines, idx),
                )
            )
    return symbols, imports


_GO_RUST_RE = re.compile(
    r"^\s*(?:(pub(?:\([^)]*\))?)\s+)?(?:async\s+)?(func|fn|struct|trait|type|interface)\s+(?:\([^)]*\)\s*)?([A-Za-z_]\w*)"
)
_JVM_CS_IMPORT_RE = re.compile(r"^\s*(?:import|using)\s+(?:static\s+)?([A-Za-z_][\w.*]*)", re.MULTILINE)
_JVM_CS_TYPE_RE = re.compile(
    r"^\s*(?:@\w+(?:\([^)]*\))?\s+)*(?:(public|protected|private|internal)\s+)?(?:data\s+|sealed\s+|abstract\s+|final\s+|static\s+|open\s+|partial\s+)*(class|interface|enum|record|object)\s+([A-Za-z_]\w*)"
)
_KOTLIN_FUN_RE = re.compile(
    r"^\s*(?:(public|protected|private|internal)\s+)?(?:override\s+|suspend\s+|inline\s+)*fun\s+(?:<[^>]+>\s+)?(?:[A-Za-z_][\w.<>?]*\.)?([A-Za-z_]\w*)\s*\("
)
_JAVA_CS_METHOD_RE = re.compile(
    r"^\s*(public|protected|private|internal)\s+(?:static\s+|final\s+|async\s+|override\s+|virtual\s+|synchronized\s+)*[\w<>?\[\],.\s]+\s+([A-Za-z_]\w*)\s*\("
)
_DART_IMPORT_RE = re.compile(r"""^\s*import\s+['"]([^'"]+)['"]""", re.MULTILINE)
_DART_DECL_RE = re.compile(
    r"^\s*(?:abstract\s+|sealed\s+|base\s+|final\s+)?(class|mixin|enum|extension|typedef)\s+([A-Za-z_]\w*)"
)
_DART_FN_RE = re.compile(r"^\s*(?:Future<[^>]+>|Stream<[^>]+>|void|int|double|num|bool|String|dynamic|[A-Z]\w*(?:<[^>]+>)?\??)\s+([A-Za-z_]\w*)\s*\(")
_PHP_IMPORT_RE = re.compile(r"^\s*use\s+([A-Za-z_][\w\\]*)", re.MULTILINE)
_PHP_DECL_RE = re.compile(r"^\s*(?:(public|protected|private)\s+)?(?:static\s+|final\s+|abstract\s+)*(class|interface|trait|function)\s+([A-Za-z_]\w*)")


def _parse_go_rust(rel_path: str, language: str, source: str) -> tuple[list[SymbolRecord], list[str]]:
    symbols: list[SymbolRecord] = []
    imports: list[str] = []
    lines = source.splitlines()
    for idx, line in enumerate(lines):
        stripped = line.strip()
        if language == "go":
            m_imp = re.match(r'^import\s+(?:[A-Za-z_]\w*\s+)?"([^"]+)"', stripped)
            if m_imp:
                imports.append(m_imp.group(1))
            elif stripped.startswith('"') and stripped.endswith('"'):
                imports.append(stripped.strip('"'))
        elif language == "rust" and stripped.startswith("use "):
            imports.append(stripped[4:].rstrip(";").strip())
        m = _GO_RUST_RE.match(line)
        if m:
            pub_kw, raw_kind, name = m.group(1), m.group(2), m.group(3)
            exported = bool(pub_kw) if language == "rust" else name[0].isupper()
            kind = "function" if raw_kind in {"func", "fn"} else raw_kind
            symbols.append(
                SymbolRecord(
                    rel_path=rel_path,
                    language=language,
                    kind=kind,
                    name=name,
                    signature=stripped.rstrip("{").strip()[:200],
                    start_line=idx + 1,
                    end_line=_estimate_block_end(lines, idx),
                    exported=exported,
                    doc=_find_preceding_doc(lines, idx),
                )
            )
    return symbols, sorted(set(imports))


def _parse_jvm_cs(rel_path: str, language: str, source: str) -> tuple[list[SymbolRecord], list[str]]:
    symbols: list[SymbolRecord] = []
    imports = sorted(set(_JVM_CS_IMPORT_RE.findall(source)))
    lines = source.splitlines()
    for idx, line in enumerate(lines):
        m = _JVM_CS_TYPE_RE.match(line)
        if m:
            access = m.group(1) or ("public" if language == "kotlin" else "internal")
            symbols.append(
                SymbolRecord(
                    rel_path=rel_path,
                    language=language,
                    kind=m.group(2),
                    name=m.group(3),
                    signature=line.strip().rstrip("{").strip()[:200],
                    start_line=idx + 1,
                    end_line=_estimate_block_end(lines, idx),
                    exported=access not in {"private", "protected"},
                    doc=_find_preceding_doc(lines, idx),
                )
            )
            continue
        if language == "kotlin":
            mk = _KOTLIN_FUN_RE.match(line)
            if mk:
                access = mk.group(1) or "public"
                symbols.append(
                    SymbolRecord(
                        rel_path=rel_path,
                        language=language,
                        kind="function",
                        name=mk.group(2),
                        signature=line.strip().rstrip("{").strip()[:200],
                        start_line=idx + 1,
                        end_line=_estimate_block_end(lines, idx),
                        exported=access not in {"private", "protected"},
                        doc=_find_preceding_doc(lines, idx),
                    )
                )
        else:
            mm = _JAVA_CS_METHOD_RE.match(line)
            if mm and mm.group(2) not in {"if", "for", "while", "switch", "catch"}:
                access = mm.group(1)
                symbols.append(
                    SymbolRecord(
                        rel_path=rel_path,
                        language=language,
                        kind="method",
                        name=mm.group(2),
                        signature=line.strip().rstrip("{").strip()[:200],
                        start_line=idx + 1,
                        end_line=_estimate_block_end(lines, idx),
                        exported=access in {"public", "internal"},
                        doc=_find_preceding_doc(lines, idx),
                    )
                )
    return symbols, imports


def _parse_dart(rel_path: str, source: str) -> tuple[list[SymbolRecord], list[str]]:
    symbols: list[SymbolRecord] = []
    imports = sorted(set(_DART_IMPORT_RE.findall(source)))
    lines = source.splitlines()
    for idx, line in enumerate(lines):
        m = _DART_DECL_RE.match(line)
        if m:
            name = m.group(2)
            symbols.append(
                SymbolRecord(
                    rel_path=rel_path,
                    language="dart",
                    kind=m.group(1),
                    name=name,
                    signature=line.strip().rstrip("{").strip()[:200],
                    start_line=idx + 1,
                    end_line=_estimate_block_end(lines, idx),
                    exported=not name.startswith("_"),
                    doc=_find_preceding_doc(lines, idx),
                )
            )
            continue
        mf = _DART_FN_RE.match(line)
        if mf and mf.group(1) not in {"if", "for", "while", "switch"}:
            name = mf.group(1)
            symbols.append(
                SymbolRecord(
                    rel_path=rel_path,
                    language="dart",
                    kind="function",
                    name=name,
                    signature=line.strip().rstrip("{").strip()[:200],
                    start_line=idx + 1,
                    end_line=_estimate_block_end(lines, idx),
                    exported=not name.startswith("_"),
                    doc=_find_preceding_doc(lines, idx),
                )
            )
    return symbols, imports


def _parse_php(rel_path: str, source: str) -> tuple[list[SymbolRecord], list[str]]:
    symbols: list[SymbolRecord] = []
    imports = sorted(set(_PHP_IMPORT_RE.findall(source)))
    lines = source.splitlines()
    for idx, line in enumerate(lines):
        m = _PHP_DECL_RE.match(line)
        if m:
            access = m.group(1) or "public"
            symbols.append(
                SymbolRecord(
                    rel_path=rel_path,
                    language="php",
                    kind=m.group(2),
                    name=m.group(3),
                    signature=line.strip().rstrip("{").strip()[:200],
                    start_line=idx + 1,
                    end_line=_estimate_block_end(lines, idx),
                    exported=access == "public",
                    doc=_find_preceding_doc(lines, idx),
                )
            )
    return symbols, imports


def extract_file_intel(rel_path: str, source: str) -> tuple[str | None, list[SymbolRecord], list[str]]:
    lang = detect_language(rel_path)
    if lang is None:
        return None, [], []
    if lang == "python":
        syms, imps = _parse_python(rel_path, source)
    elif lang in {"typescript", "javascript"}:
        syms, imps = _parse_js_ts(rel_path, lang, source)
    elif lang == "swift":
        syms, imps = _parse_swift(rel_path, source)
    elif lang in {"java", "kotlin", "csharp"}:
        syms, imps = _parse_jvm_cs(rel_path, lang, source)
    elif lang == "dart":
        syms, imps = _parse_dart(rel_path, source)
    elif lang == "php":
        syms, imps = _parse_php(rel_path, source)
    else:
        syms, imps = _parse_go_rust(rel_path, lang, source)
    return lang, syms, imps


def _normalize_code_line(line: str) -> str:
    s = line.strip()
    if not s or s.startswith(("#", "//", "/*", "*", "*/", "import ", "from ", "export {", "return")):
        return ""
    s = re.sub(r"(['\"])(?:\\.|(?!\1).)*\1", "STR", s)
    s = re.sub(r"\b\d+(?:\.\d+)?\b", "NUM", s)
    s = re.sub(r"\s+", " ", s)
    return s if len(s) >= 8 else ""


def _line_shingles(source: str, window: int = 4) -> list[tuple[int, str]]:
    """Build normalized sliding-window hashes for deterministic duplicate detection."""
    norm_lines: list[tuple[int, str]] = []
    for idx, line in enumerate(source.splitlines(), start=1):
        norm = _normalize_code_line(line)
        if norm:
            norm_lines.append((idx, norm))
    if len(norm_lines) < window:
        return []
    shingles: list[tuple[int, str]] = []
    for i in range(len(norm_lines) - window + 1):
        block = "\n".join(item[1] for item in norm_lines[i : i + window])
        digest = hashlib.blake2b(block.encode("utf-8"), digest_size=8).hexdigest()
        shingles.append((norm_lines[i][0], digest))
    return shingles


class CodeIndexer:
    """SQLite-backed incremental workspace symbol and import indexer."""

    def __init__(self, state_dir: Path | None = None) -> None:
        self.state_dir = state_dir or DEFAULT_INDEX_DIR
        self.state_dir.mkdir(parents=True, exist_ok=True)

    def _db_path(self, project_dir: str) -> Path:
        key = hashlib.sha256(os.path.realpath(project_dir).encode("utf-8")).hexdigest()[:16]
        return self.state_dir / f"{key}.sqlite"

    def _connect(self, project_dir: str) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self._db_path(project_dir)), timeout=10.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS files (
                rel_path TEXT PRIMARY KEY,
                language TEXT NOT NULL,
                mtime_ns INTEGER NOT NULL,
                size INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS symbols (
                rel_path TEXT NOT NULL,
                language TEXT NOT NULL,
                kind TEXT NOT NULL,
                name TEXT NOT NULL,
                signature TEXT NOT NULL,
                start_line INTEGER NOT NULL,
                end_line INTEGER NOT NULL,
                exported INTEGER NOT NULL,
                doc TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_symbols_path ON symbols(rel_path);
            CREATE INDEX IF NOT EXISTS idx_symbols_name ON symbols(name);
            CREATE TABLE IF NOT EXISTS imports (
                rel_path TEXT NOT NULL,
                target TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_imports_path ON imports(rel_path);
            CREATE INDEX IF NOT EXISTS idx_imports_target ON imports(target);
            """
        )
        return conn

    def _index_single_file(
        self,
        conn: sqlite3.Connection,
        rel_path: str,
        full_path: str,
        mtime_ns: int,
        size: int,
    ) -> bool:
        try:
            source = Path(full_path).read_text(encoding="utf-8", errors="replace")
        except OSError:
            return False
        lang, symbols, imports = extract_file_intel(rel_path, source)
        if lang is None:
            return False

        conn.execute("DELETE FROM symbols WHERE rel_path = ?", (rel_path,))
        conn.execute("DELETE FROM imports WHERE rel_path = ?", (rel_path,))
        conn.execute(
            "INSERT OR REPLACE INTO files (rel_path, language, mtime_ns, size) VALUES (?, ?, ?, ?)",
            (rel_path, lang, mtime_ns, size),
        )
        if symbols:
            conn.executemany(
                """
                INSERT INTO symbols (rel_path, language, kind, name, signature, start_line, end_line, exported, doc)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    (
                        s.rel_path,
                        s.language,
                        s.kind,
                        s.name,
                        s.signature,
                        s.start_line,
                        s.end_line,
                        1 if s.exported else 0,
                        s.doc,
                    )
                    for s in symbols
                ],
            )
        if imports:
            conn.executemany(
                "INSERT INTO imports (rel_path, target) VALUES (?, ?)",
                [(rel_path, imp) for imp in imports],
            )
        return True

    def sync_project(self, project_dir: str) -> dict[str, Any]:
        root = os.path.realpath(project_dir)
        conn = self._connect(root)
        try:
            existing = {
                row["rel_path"]: (row["mtime_ns"], row["size"])
                for row in conn.execute("SELECT rel_path, mtime_ns, size FROM files")
            }
            seen: set[str] = set()
            updated = 0
            for dirpath, dirnames, filenames in os.walk(root):
                dirnames[:] = sorted(d for d in dirnames if d not in IGNORED_DIRS)
                for fn in sorted(filenames):
                    full = os.path.join(dirpath, fn)
                    rel = os.path.relpath(full, root).replace(os.sep, "/")
                    if detect_language(rel) is None or is_blocked_sensitive_path(full):
                        continue
                    try:
                        st = os.stat(full)
                    except OSError:
                        continue
                    if st.st_size > MAX_INDEX_FILE_BYTES:
                        continue
                    seen.add(rel)
                    prev = existing.get(rel)
                    if prev != (st.st_mtime_ns, st.st_size):
                        if self._index_single_file(conn, rel, full, st.st_mtime_ns, st.st_size):
                            updated += 1

            removed_paths = [p for p in existing if p not in seen]
            for rel in removed_paths:
                conn.execute("DELETE FROM files WHERE rel_path = ?", (rel,))
                conn.execute("DELETE FROM symbols WHERE rel_path = ?", (rel,))
                conn.execute("DELETE FROM imports WHERE rel_path = ?", (rel,))

            conn.commit()
            file_count = conn.execute("SELECT COUNT(*) FROM files").fetchone()[0]
            symbol_count = conn.execute("SELECT COUNT(*) FROM symbols").fetchone()[0]
            return {
                "indexed_files": file_count,
                "indexed_symbols": symbol_count,
                "updated_files": updated,
                "removed_files": len(removed_paths),
            }
        finally:
            conn.close()

    def update_file(self, project_dir: str, rel_path: str) -> None:
        root = os.path.realpath(project_dir)
        rel = rel_path.replace(os.sep, "/")
        full = os.path.join(root, rel)
        conn = self._connect(root)
        try:
            if not os.path.isfile(full) or detect_language(rel) is None:
                conn.execute("DELETE FROM files WHERE rel_path = ?", (rel,))
                conn.execute("DELETE FROM symbols WHERE rel_path = ?", (rel,))
                conn.execute("DELETE FROM imports WHERE rel_path = ?", (rel,))
            else:
                st = os.stat(full)
                if st.st_size <= MAX_INDEX_FILE_BYTES:
                    self._index_single_file(conn, rel, full, st.st_mtime_ns, st.st_size)
            conn.commit()
        finally:
            conn.close()

    def get_file_outline(self, project_dir: str, rel_path: str) -> dict[str, Any]:
        root = os.path.realpath(project_dir)
        rel = rel_path.replace(os.sep, "/")
        full = os.path.join(root, rel)
        source = Path(full).read_text(encoding="utf-8", errors="replace")
        lang, symbols, imports = extract_file_intel(rel, source)
        self.update_file(root, rel)
        return {
            "file": rel,
            "language": lang or "unknown",
            "line_count": len(source.splitlines()),
            "imports": imports,
            "symbol_count": len(symbols),
            "symbols": [s.to_dict() for s in symbols],
        }

    def find_reusable(
        self,
        project_dir: str,
        *,
        query: str = "",
        reusable_paths: list[str] | tuple[str, ...] = DEFAULT_REUSABLE_PATHS,
        exported_only: bool = True,
        limit: int = 25,
    ) -> dict[str, Any]:
        stats = self.sync_project(project_dir)
        root = os.path.realpath(project_dir)
        tokens = [t.lower() for t in re.findall(r"[A-Za-z0-9_]+", query) if len(t) >= 2]
        norm_reusable = tuple(p.strip("/").replace("\\", "/") for p in reusable_paths if p.strip("/"))

        conn = self._connect(root)
        try:
            sql = "SELECT rel_path, language, kind, name, signature, start_line, end_line, exported, doc FROM symbols"
            if exported_only:
                sql += " WHERE exported = 1"
            rows = conn.execute(sql).fetchall()
        finally:
            conn.close()

        scored: list[tuple[int, dict[str, Any]]] = []
        for row in rows:
            rel = row["rel_path"]
            in_reusable = any(rel == rp or rel.startswith(rp + "/") for rp in norm_reusable)
            haystack = f"{row['name']} {row['signature']} {row['doc']} {rel}".lower()

            score = 20 if in_reusable else 0
            if tokens:
                matched = 0
                for tok in tokens:
                    if tok == row["name"].lower():
                        score += 50
                        matched += 1
                    elif tok in row["name"].lower():
                        score += 25
                        matched += 1
                    elif tok in haystack:
                        score += 10
                        matched += 1
                if matched == 0:
                    continue
            else:
                if not in_reusable:
                    continue

            scored.append(
                (
                    score,
                    {
                        "file": rel,
                        "language": row["language"],
                        "kind": row["kind"],
                        "name": row["name"],
                        "signature": row["signature"],
                        "start_line": row["start_line"],
                        "end_line": row["end_line"],
                        "doc": row["doc"],
                        "in_reusable_path": in_reusable,
                    },
                )
            )

        scored.sort(key=lambda item: (-item[0], item[1]["file"], item[1]["start_line"]))
        results = [item[1] for item in scored[:limit]]
        return {
            "query": query,
            "reusable_paths": list(norm_reusable),
            "count": len(results),
            "matches": results,
            "index_stats": stats,
        }

    def get_symbol_impact(self, project_dir: str, target: str, limit: int = 40) -> dict[str, Any]:
        stats = self.sync_project(project_dir)
        root = os.path.realpath(project_dir)
        clean_target = target.strip().replace("\\", "/")
        stem = Path(clean_target).stem

        conn = self._connect(root)
        try:
            defs = [
                dict(row)
                for row in conn.execute(
                    "SELECT rel_path, kind, name, signature, start_line, end_line FROM symbols WHERE name = ? OR rel_path = ? LIMIT ?",
                    (clean_target, clean_target, limit),
                ).fetchall()
            ]
            importers = [
                {"file": row["rel_path"], "import_target": row["target"]}
                for row in conn.execute(
                    "SELECT rel_path, target FROM imports WHERE target LIKE ? OR target LIKE ? LIMIT ?",
                    (f"%{clean_target}%", f"%{stem}%", limit),
                ).fetchall()
                if row["rel_path"] != clean_target
            ]
        finally:
            conn.close()

        return {
            "target": target,
            "definitions": defs,
            "imported_by_count": len(importers),
            "imported_by": importers,
            "index_stats": stats,
        }

    def find_duplicates(
        self,
        project_dir: str,
        rel_path: str,
        source: str,
        *,
        min_lines: int = 6,
        similarity_threshold: float = 0.75,
        reusable_paths: list[str] | tuple[str, ...] = DEFAULT_REUSABLE_PATHS,
    ) -> list[dict[str, Any]]:
        """Detect structural/token overlap between target source and existing repo files."""
        root = os.path.realpath(project_dir)
        rel = rel_path.replace(os.sep, "/")
        lang = detect_language(rel)
        if lang is None:
            return []

        window = max(3, min(min_lines - 1, 4))
        target_shingles = _line_shingles(source, window=window)
        if not target_shingles:
            return []
        target_set = {digest for _, digest in target_shingles}
        norm_reusable = tuple(p.strip("/").replace("\\", "/") for p in reusable_paths if p.strip("/"))

        self.sync_project(root)
        conn = self._connect(root)
        try:
            candidates = [
                row["rel_path"]
                for row in conn.execute(
                    "SELECT rel_path FROM files WHERE language = ? AND rel_path != ?",
                    (lang, rel),
                ).fetchall()
            ]
        finally:
            conn.close()

        # Prioritize reusable paths first
        candidates.sort(key=lambda p: (0 if any(p == rp or p.startswith(rp + "/") for rp in norm_reusable) else 1, p))

        findings: list[dict[str, Any]] = []
        for cand_rel in candidates[:200]:
            cand_full = os.path.join(root, cand_rel)
            try:
                cand_src = Path(cand_full).read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            cand_shingles = _line_shingles(cand_src, window=window)
            if not cand_shingles:
                continue
            cand_map: dict[str, int] = {}
            for ln, dg in cand_shingles:
                cand_map.setdefault(dg, ln)
            overlap = target_set.intersection(cand_map.keys())
            if not overlap:
                continue
            in_reusable = any(cand_rel == rp or cand_rel.startswith(rp + "/") for rp in norm_reusable)
            denom = min(len(target_set), len(cand_map))
            ratio = len(overlap) / max(denom, 1)
            if ratio >= similarity_threshold or len(overlap) >= max(3, min_lines) or (in_reusable and len(overlap) >= 1):
                sample_line = next(ln for ln, dg in target_shingles if dg in overlap)
                cand_line = cand_map[next(iter(overlap))]
                findings.append(
                    {
                        "existing_file": cand_rel,
                        "existing_line": cand_line,
                        "target_line": sample_line,
                        "similarity": round(ratio, 2),
                        "matching_blocks": len(overlap),
                        "in_reusable_path": in_reusable,
                    }
                )
                if len(findings) >= 5:
                    break
        return findings
