"""Zero-dependency SQLite incremental symbol, import, FTS5 search, and inverted shingle duplicate indexer."""

from __future__ import annotations

import ast
import hashlib
import os
import re
import sqlite3
import stat
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Iterator

from .config import IGNORED_DIRS, is_blocked_sensitive_path
from .lexer import split_identifier_tokens, strip_comments_and_strings

DEFAULT_INDEX_DIR = Path.home() / ".local" / "state" / "codeleash" / "indexes"

MAX_INDEX_FILE_BYTES = 512 * 1024  # 512 KB per source file
SCHEMA_VERSION = 2
SHINGLE_WINDOW = 3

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

# Pre-compiled normalization regexes (eliminates per-line regex compilation)
_NORM_STR_RE = re.compile(r"(['\"])(?:\\.|(?!\1).)*\1")
_NORM_NUM_RE = re.compile(r"\b\d+(?:\.\d+)?\b")
_NORM_WS_RE = re.compile(r"\s+")

_FTS5_AVAILABLE: bool | None = None
_SCHEMA_READY: set[str] = set()


def _has_fts5() -> bool:
    global _FTS5_AVAILABLE
    if _FTS5_AVAILABLE is None:
        try:
            c = sqlite3.connect(":memory:")
            c.execute("CREATE VIRTUAL TABLE _t USING fts5(x)")
            c.close()
            _FTS5_AVAILABLE = True
        except sqlite3.Error:
            _FTS5_AVAILABLE = False
    return _FTS5_AVAILABLE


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


@dataclass(frozen=True)
class ImportRecord:
    target: str
    line: int
    names: tuple[str, ...] = ()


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


def _parse_python(
    rel_path: str,
    source: str,
    *,
    py_tree: ast.AST | None = None,
) -> tuple[list[SymbolRecord], list[ImportRecord]]:
    symbols: list[SymbolRecord] = []
    imports: list[ImportRecord] = []
    tree = py_tree
    if tree is None:
        try:
            tree = ast.parse(source, filename=rel_path)
        except SyntaxError:
            return symbols, imports

    explicit_all: set[str] | None = None
    body = getattr(tree, "body", [])
    for node in body:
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
                leaf = alias.name.rsplit(".", 1)[-1]
                imports.append(ImportRecord(target=alias.name, line=node.lineno, names=(leaf,)))
        elif isinstance(node, ast.ImportFrom):
            prefix = "." * node.level
            mod = node.module or ""
            names = tuple(a.name for a in node.names if a.name and a.name != "*")
            imports.append(ImportRecord(target=f"{prefix}{mod}", line=node.lineno, names=names))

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

    for node in body:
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


_JS_IMPORT_FULL_RE = re.compile(
    r"""(?:import\s+([\s\S]*?)\s+from\s+|import\s+|require\s*\(\s*)['"]([^'"]+)['"]""",
)
_JS_NAMED_IMPORT_RE = re.compile(r"\{([^}]+)\}")
_JS_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("function", re.compile(r"^\s*(export\s+(?:default\s+)?)?(?:async\s+)?function\s*\*?\s+([A-Za-z_$][\w$]*)\s*(?:<[^>]*>)?\s*\(")),
    ("class", re.compile(r"^\s*(export\s+(?:default\s+)?)?(?:abstract\s+)?class\s+([A-Za-z_$][\w$]*)")),
    ("interface", re.compile(r"^\s*(export\s+)?interface\s+([A-Za-z_$][\w$]*)")),
    ("type", re.compile(r"^\s*(export\s+)?type\s+([A-Za-z_$][\w$]*)\s*(?:<[^>]*>)?\s*=")),
    (
        "function",
        re.compile(
            r"^\s*(export\s+)?const\s+([A-Za-z_$][\w$]*)\s*(?::[^=]+)?=\s*(?:async\s+)?(?:\([^)]*\)|[A-Za-z_$][\w$]*)\s*(?::[^=]+)?=>"
        ),
    ),
    (
        "function",
        re.compile(
            r"^\s*(export\s+)?const\s+([A-Za-z_$][\w$]*)\s*(?::[^=]+)?=\s*(?:React\.)?(?:memo|forwardRef)\s*\("
        ),
    ),
)
_JS_CLASS_METHOD_RE = re.compile(
    r"^\s{2,}(?:(public|protected|private)\s+)?(?:static\s+|readonly\s+|override\s+|async\s+|get\s+|set\s+)*([A-Za-z_$][\w$]*)\s*(?:<[^>]*>)?\s*\([^)]*\)\s*(?::[^{;]+)?\{"
)
_JS_RESERVED_WORDS = frozenset({"if", "for", "while", "switch", "catch", "constructor", "return", "else", "try", "finally"})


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


def _estimate_block_end(sanitized_lines: list[str], start_idx: int) -> int:
    depth = 0
    seen_brace = False
    max_scan = min(len(sanitized_lines), start_idx + 250)
    for i in range(start_idx, max_scan):
        line = sanitized_lines[i]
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
    """Extract <script> blocks for .vue/.svelte while preserving exact original line numbers."""
    if not rel_path.lower().endswith((".vue", ".svelte")):
        return source
    matches = list(_SCRIPT_TAG_RE.finditer(source))
    if not matches:
        return source
    out: list[str] = []
    cursor = 0
    for m in matches:
        start, end = m.span(1)
        # Preserve exact newline count before this <script> body
        out.append("\n" * source[cursor:start].count("\n"))
        out.append(source[start:end])
        cursor = end
    out.append("\n" * source[cursor:].count("\n"))
    return "".join(out)


def _parse_js_import_names(clause: str | None) -> tuple[str, ...]:
    if not clause:
        return ()
    names: list[str] = []
    m_named = _JS_NAMED_IMPORT_RE.search(clause)
    if m_named:
        for part in m_named.group(1).split(","):
            tok = part.strip()
            if not tok:
                continue
            if tok.startswith("type "):
                tok = tok[5:].strip()
            orig = tok.split(" as ", 1)[0].strip()
            if orig and orig.isidentifier():
                names.append(orig)
        rest = _JS_NAMED_IMPORT_RE.sub("", clause)
    else:
        rest = clause
    for part in rest.split(","):
        tok = part.strip()
        if tok.startswith("type "):
            tok = tok[5:].strip()
        if tok and not tok.startswith("*") and tok.isidentifier():
            names.append(tok)
    return tuple(dict.fromkeys(names))


def _parse_js_ts(rel_path: str, language: str, source: str) -> tuple[list[SymbolRecord], list[ImportRecord]]:
    effective = _extract_sfc_script(rel_path, source)
    sanitized = strip_comments_and_strings(effective, language)
    symbols: list[SymbolRecord] = []
    imports: list[ImportRecord] = []

    for m in _JS_IMPORT_FULL_RE.finditer(effective):
        clause = m.group(1)
        target = m.group(2)
        line_no = effective.count("\n", 0, m.start()) + 1
        # Skip imports inside comments by checking sanitized text at the same offset
        if sanitized[m.start() : m.start() + 6].strip() == "":
            continue
        names = _parse_js_import_names(clause)
        imports.append(ImportRecord(target=target, line=line_no, names=names))

    lines = effective.splitlines()
    san_lines = sanitized.splitlines()
    if len(san_lines) < len(lines):
        san_lines.extend([""] * (len(lines) - len(san_lines)))

    current_class: str | None = None
    current_class_end = -1

    for idx, line in enumerate(lines):
        san_line = san_lines[idx]
        if current_class is not None and (idx + 1) > current_class_end:
            current_class = None
            current_class_end = -1

        matched_top = False
        for kind, pat in _JS_PATTERNS:
            m = pat.match(san_line)
            if m:
                exported = bool(m.group(1))
                name = m.group(2)
                end_line = (
                    _estimate_block_end(san_lines, idx)
                    if "{" in san_line or kind in {"function", "class", "interface"}
                    else idx + 1
                )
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
                if kind == "class":
                    current_class = name
                    current_class_end = end_line
                matched_top = True
                break

        if not matched_top and current_class is not None:
            mm = _JS_CLASS_METHOD_RE.match(san_line)
            if mm and mm.group(2) not in _JS_RESERVED_WORDS:
                access = mm.group(1) or "public"
                mname = mm.group(2)
                symbols.append(
                    SymbolRecord(
                        rel_path=rel_path,
                        language=language,
                        kind="method",
                        name=f"{current_class}.{mname}",
                        signature=line.strip().rstrip("{").strip()[:200],
                        start_line=idx + 1,
                        end_line=_estimate_block_end(san_lines, idx),
                        exported=access != "private",
                        doc=_find_preceding_doc(lines, idx),
                    )
                )

    return symbols, imports


_SWIFT_IMPORT_RE = re.compile(r"^\s*(?:@\w+\s+)*import\s+(?:(?:typealias|struct|class|enum|protocol|let|var|func)\s+)?([A-Za-z_][\w.]*)")
_SWIFT_DECL_RE = re.compile(
    r"^\s*(?:@\w+(?:\([^)]*\))?\s+)*(?:(public|open|internal|fileprivate|private)\s+)?(?:final\s+|static\s+|class\s+|override\s+|mutating\s+|nonisolated\s+|indirect\s+|convenience\s+|required\s+)*(func|class|struct|enum|protocol|actor|extension|typealias|init)\b(?:\s+([A-Za-z_]\w*))?"
)


def _parse_swift(rel_path: str, source: str) -> tuple[list[SymbolRecord], list[ImportRecord]]:
    sanitized = strip_comments_and_strings(source, "swift")
    symbols: list[SymbolRecord] = []
    imports: list[ImportRecord] = []
    lines = source.splitlines()
    san_lines = sanitized.splitlines()
    if len(san_lines) < len(lines):
        san_lines.extend([""] * (len(lines) - len(san_lines)))

    for idx, line in enumerate(lines):
        san_line = san_lines[idx]
        mi = _SWIFT_IMPORT_RE.match(san_line)
        if mi:
            imports.append(ImportRecord(target=mi.group(1), line=idx + 1))
            continue
        m = _SWIFT_DECL_RE.match(san_line)
        if m:
            access = m.group(1) or "internal"
            raw_kind = m.group(2)
            name = m.group(3) or ("init" if raw_kind == "init" else "")
            if not name:
                continue
            kind = "function" if raw_kind in {"func", "init"} else raw_kind
            exported = access not in {"private", "fileprivate"}
            end_line = idx + 1 if raw_kind == "typealias" else _estimate_block_end(san_lines, idx)
            symbols.append(
                SymbolRecord(
                    rel_path=rel_path,
                    language="swift",
                    kind=kind,
                    name=name,
                    signature=line.strip().rstrip("{").strip()[:200],
                    start_line=idx + 1,
                    end_line=end_line,
                    exported=exported,
                    doc=_find_preceding_doc(lines, idx),
                )
            )
    return symbols, imports


_GO_RUST_RE = re.compile(
    r"^\s*(?:(pub(?:\([^)]*\))?)\s+)?(?:async\s+)?(func|fn|struct|trait|type|interface)\s+(?:\([^)]*\)\s*)?([A-Za-z_]\w*)"
)
_JVM_CS_IMPORT_RE = re.compile(
    r"^\s*(?:global\s+)?(?:import|using)\s+(?:static\s+)?(?:[A-Za-z_]\w*\s*=\s*)?([A-Za-z_][\w.*]*)"
)
_JVM_CS_NAMESPACE_RE = re.compile(r"^\s*(?:package|namespace)\s+([A-Za-z_][\w.]*)")
_JVM_CS_TYPE_RE = re.compile(
    r"^\s*(?:@\w+(?:\([^)]*\))?\s+|\[[^\]]+\]\s+)*(?:(public|protected|private|internal)\s+)?"
    r"(?:data\s+|sealed\s+|abstract\s+|final\s+|static\s+|open\s+|partial\s+|readonly\s+|ref\s+)*"
    r"(record\s+struct|record\s+class|class|interface|enum|record|struct|object)\s+([A-Za-z_]\w*)"
)
_KOTLIN_FUN_RE = re.compile(
    r"^\s*(?:@\w+(?:\([^)]*\))?\s+)*(?:(public|protected|private|internal)\s+)?(?:override\s+|suspend\s+|inline\s+)*fun\s+(?:<[^>]+>\s+)?(?:[A-Za-z_][\w.<>?]*\.)?([A-Za-z_]\w*)\s*\("
)
_JAVA_CS_METHOD_RE = re.compile(
    r"^\s*(?:@\w+(?:\([^)]*\))?\s+|\[[^\]]+\]\s+)*(public|protected|private|internal)\s+"
    r"(?:static\s+|final\s+|async\s+|override\s+|virtual\s+|abstract\s+|sealed\s+|extern\s+|new\s+|synchronized\s+|partial\s+)*"
    r"(?:<[^>]+>\s+)?[\w<>?\[\],.]+(?:\s+[\w<>?\[\],.]+){0,2}\s+([A-Za-z_]\w*)\s*(?:<[^>]+>)?\s*\("
)
_CS_PROPERTY_RE = re.compile(
    r"^\s*(?:public|protected|private|internal)\s+"
    r"(?:static\s+|virtual\s+|override\s+|abstract\s+|required\s+|readonly\s+|new\s+)*"
    r"[\w<>?\[\],.]+(?:\s+[\w<>?\[\],.]+){0,2}\s+([A-Za-z_]\w*)\s*(?:\{\s*(?:get|set|init)\b|=>)"
)
_JVM_CS_DECL_HINT_RE = re.compile(r"\b(?:public|protected|private|internal|fun)\b")
_DART_IMPORT_RE = re.compile(r"""^\s*import\s+['"]([^'"]+)['"]""")
_DART_DECL_RE = re.compile(
    r"^\s*(?:abstract\s+|sealed\s+|base\s+|final\s+)?(class|mixin|enum|extension|typedef)\s+([A-Za-z_]\w*)"
)
_DART_FN_RE = re.compile(
    r"^\s*(?:Future<[^>]+>|Stream<[^>]+>|void|int|double|num|bool|String|dynamic|[A-Z]\w*(?:<[^>]+>)?\??)\s+([A-Za-z_]\w*)\s*\("
)
_PHP_IMPORT_RE = re.compile(r"^\s*use\s+([A-Za-z_][\w\\]*)")
_PHP_DECL_RE = re.compile(
    r"^\s*(?:(public|protected|private)\s+)?(?:static\s+|final\s+|abstract\s+)*(class|interface|trait|function)\s+([A-Za-z_]\w*)"
)


def _parse_go_rust(rel_path: str, language: str, source: str) -> tuple[list[SymbolRecord], list[ImportRecord]]:
    sanitized = strip_comments_and_strings(source, language)
    symbols: list[SymbolRecord] = []
    imports: list[ImportRecord] = []
    lines = source.splitlines()
    san_lines = sanitized.splitlines()
    if len(san_lines) < len(lines):
        san_lines.extend([""] * (len(lines) - len(san_lines)))

    in_go_import_block = False
    for idx, line in enumerate(lines):
        stripped = line.strip()
        san_line = san_lines[idx]
        if language == "go":
            if stripped.startswith("import ("):
                in_go_import_block = True
                continue
            if in_go_import_block:
                if stripped.startswith(")"):
                    in_go_import_block = False
                    continue
                m_blk = re.match(r'^(?:[A-Za-z_.]\w*\s+)?"([^"]+)"', stripped)
                if m_blk:
                    imports.append(ImportRecord(target=m_blk.group(1), line=idx + 1))
                continue
            m_imp = re.match(r'^import\s+(?:[A-Za-z_.]\w*\s+)?"([^"]+)"', stripped)
            if m_imp:
                imports.append(ImportRecord(target=m_imp.group(1), line=idx + 1))
                continue
        elif language == "rust" and san_line.strip().startswith("use "):
            target = stripped[4:].rstrip(";").strip()
            leaf = target.rsplit("::", 1)[-1].strip("{}").strip()
            names = tuple(p.strip() for p in leaf.split(",") if p.strip().isidentifier())
            imports.append(ImportRecord(target=target, line=idx + 1, names=names))
            continue

        m = _GO_RUST_RE.match(san_line)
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
                    end_line=_estimate_block_end(san_lines, idx),
                    exported=exported,
                    doc=_find_preceding_doc(lines, idx),
                )
            )
    return symbols, imports


def _parse_jvm_cs(rel_path: str, language: str, source: str) -> tuple[list[SymbolRecord], list[ImportRecord]]:
    sanitized = strip_comments_and_strings(source, language)
    symbols: list[SymbolRecord] = []
    imports: list[ImportRecord] = []
    lines = source.splitlines()
    san_lines = sanitized.splitlines()
    if len(san_lines) < len(lines):
        san_lines.extend([""] * (len(lines) - len(san_lines)))

    current_namespace = ""
    n_lines = len(lines)
    for idx, line in enumerate(lines):
        san_line = san_lines[idx]
        mns = _JVM_CS_NAMESPACE_RE.match(san_line)
        if mns:
            current_namespace = mns.group(1)
            continue
        mi = _JVM_CS_IMPORT_RE.match(san_line)
        if mi:
            target = mi.group(1).rstrip(";")
            leaf = target.rsplit(".", 1)[-1]
            names = (leaf,) if leaf.isidentifier() else ()
            imports.append(ImportRecord(target=target, line=idx + 1, names=names))
            continue

        # Join multi-line declaration headers (e.g. return type on one line, method name on next)
        probe = san_line
        if (
            idx + 1 < n_lines
            and len(san_line) <= 400
            and san_line.strip()
            and not san_line.rstrip().endswith((";", "{", "}", ")"))
            and _JVM_CS_DECL_HINT_RE.search(san_line)
        ):
            probe = f"{san_line.rstrip()} {san_lines[idx + 1].lstrip()}"
        if len(probe) > 600:
            continue

        m = _JVM_CS_TYPE_RE.match(probe)
        if m:
            access = m.group(1) or ("public" if language == "kotlin" else "internal")
            raw_kind = " ".join(m.group(2).split())
            kind = "record" if raw_kind.startswith("record") else raw_kind
            type_name = m.group(3)
            doc = _find_preceding_doc(lines, idx)
            if current_namespace and not doc:
                doc = f"{current_namespace}.{type_name}"
            symbols.append(
                SymbolRecord(
                    rel_path=rel_path,
                    language=language,
                    kind=kind,
                    name=type_name,
                    signature=line.strip().rstrip("{").strip()[:200],
                    start_line=idx + 1,
                    end_line=_estimate_block_end(san_lines, idx),
                    exported=access not in {"private", "protected"},
                    doc=doc,
                )
            )
            continue
        if language == "kotlin":
            mk = _KOTLIN_FUN_RE.match(probe)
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
                        end_line=_estimate_block_end(san_lines, idx),
                        exported=access not in {"private", "protected"},
                        doc=_find_preceding_doc(lines, idx),
                    )
                )
        else:
            mm = _JAVA_CS_METHOD_RE.match(probe)
            if mm and mm.group(2) not in {"if", "for", "while", "switch", "catch", "foreach", "using", "lock"}:
                access = mm.group(1)
                is_expr_body = "=>" in san_line and san_line.rstrip().endswith(";")
                end_ln = idx + 1 if is_expr_body else _estimate_block_end(san_lines, idx)
                symbols.append(
                    SymbolRecord(
                        rel_path=rel_path,
                        language=language,
                        kind="method",
                        name=mm.group(2),
                        signature=line.strip().rstrip("{").strip()[:200],
                        start_line=idx + 1,
                        end_line=end_ln,
                        exported=access in {"public", "internal"},
                        doc=_find_preceding_doc(lines, idx),
                    )
                )
                continue
            if language == "csharp":
                mp = _CS_PROPERTY_RE.match(san_line)
                if mp and mp.group(1) not in {"get", "set", "init"}:
                    access_match = re.match(r"^\s*(public|protected|private|internal)\b", san_line)
                    access = access_match.group(1) if access_match else "internal"
                    symbols.append(
                        SymbolRecord(
                            rel_path=rel_path,
                            language=language,
                            kind="property",
                            name=mp.group(1),
                            signature=line.strip().rstrip("{").strip()[:200],
                            start_line=idx + 1,
                            end_line=idx + 1 if (";" in san_line or "}" in san_line) else _estimate_block_end(san_lines, idx),
                            exported=access in {"public", "internal"},
                            doc=_find_preceding_doc(lines, idx),
                        )
                    )
    return symbols, imports


def _parse_dart(rel_path: str, source: str) -> tuple[list[SymbolRecord], list[ImportRecord]]:
    sanitized = strip_comments_and_strings(source, "dart")
    symbols: list[SymbolRecord] = []
    imports: list[ImportRecord] = []
    lines = source.splitlines()
    san_lines = sanitized.splitlines()
    if len(san_lines) < len(lines):
        san_lines.extend([""] * (len(lines) - len(san_lines)))

    for idx, line in enumerate(lines):
        san_line = san_lines[idx]
        if san_line.lstrip().startswith("import "):
            mi = _DART_IMPORT_RE.match(line)
            if mi:
                imports.append(ImportRecord(target=mi.group(1), line=idx + 1))
                continue
        m = _DART_DECL_RE.match(san_line)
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
                    end_line=_estimate_block_end(san_lines, idx),
                    exported=not name.startswith("_"),
                    doc=_find_preceding_doc(lines, idx),
                )
            )
            continue
        mf = _DART_FN_RE.match(san_line)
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
                    end_line=_estimate_block_end(san_lines, idx),
                    exported=not name.startswith("_"),
                    doc=_find_preceding_doc(lines, idx),
                )
            )
    return symbols, imports


def _parse_php(rel_path: str, source: str) -> tuple[list[SymbolRecord], list[ImportRecord]]:
    sanitized = strip_comments_and_strings(source, "php")
    symbols: list[SymbolRecord] = []
    imports: list[ImportRecord] = []
    lines = source.splitlines()
    san_lines = sanitized.splitlines()
    if len(san_lines) < len(lines):
        san_lines.extend([""] * (len(lines) - len(san_lines)))

    for idx, line in enumerate(lines):
        san_line = san_lines[idx]
        mi = _PHP_IMPORT_RE.match(san_line)
        if mi:
            target = mi.group(1)
            leaf = target.rsplit("\\", 1)[-1]
            names = (leaf,) if leaf.isidentifier() else ()
            imports.append(ImportRecord(target=target, line=idx + 1, names=names))
            continue
        m = _PHP_DECL_RE.match(san_line)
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
                    end_line=_estimate_block_end(san_lines, idx),
                    exported=access == "public",
                    doc=_find_preceding_doc(lines, idx),
                )
            )
    return symbols, imports


ParserProviderFn = Callable[[str, str], tuple[list[SymbolRecord], list[ImportRecord]]]
_PARSER_PROVIDERS: dict[str, ParserProviderFn] = globals().get("_PARSER_PROVIDERS", {})


def register_parser_provider(language: str, provider: ParserProviderFn) -> None:
    """Register an optional external parser provider (e.g. Tree-sitter or LSP adapter) for a language."""
    _PARSER_PROVIDERS[language.strip().lower()] = provider


def unregister_parser_provider(language: str) -> None:
    """Remove a previously registered custom parser provider."""
    _PARSER_PROVIDERS.pop(language.strip().lower(), None)


def get_parser_provider(language: str) -> ParserProviderFn | None:
    """Look up a registered custom parser provider for a language."""
    return _PARSER_PROVIDERS.get(language.strip().lower())


def extract_file_intel_detailed(
    rel_path: str,
    source: str,
    *,
    py_tree: ast.AST | None = None,
) -> tuple[str | None, list[SymbolRecord], list[ImportRecord]]:
    lang = detect_language(rel_path)
    if lang is None:
        return None, [], []
    custom_provider = get_parser_provider(lang)
    if custom_provider is not None:
        syms, imps = custom_provider(rel_path, source)
        return lang, syms, imps
    if lang == "python":
        syms, imps = _parse_python(rel_path, source, py_tree=py_tree)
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


def extract_file_intel(
    rel_path: str,
    source: str,
    *,
    py_tree: ast.AST | None = None,
) -> tuple[str | None, list[SymbolRecord], list[str]]:
    lang, syms, imp_records = extract_file_intel_detailed(rel_path, source, py_tree=py_tree)
    imp_targets = sorted({rec.target for rec in imp_records})
    return lang, syms, imp_targets


def _normalize_code_line(line: str) -> str:
    s = line.strip()
    if not s or s.startswith(("#", "//", "/*", "*", "*/", "import ", "from ", "export {", "return")):
        return ""
    s = _NORM_STR_RE.sub("STR", s)
    s = _NORM_NUM_RE.sub("NUM", s)
    s = _NORM_WS_RE.sub(" ", s)
    return s if len(s) >= 8 else ""


def _line_shingles(source: str, window: int = SHINGLE_WINDOW) -> list[tuple[int, str]]:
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


def _iter_git_source_files(root: str) -> list[tuple[str, str, int, int]] | None:
    """Fast .gitignore-aware file enumeration via `git ls-files -z` for Git repositories."""
    if not os.path.exists(os.path.join(root, ".git")):
        return None
    try:
        proc = subprocess.run(
            ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
            cwd=root,
            capture_output=True,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0:
        return None
    results: list[tuple[str, str, int, int]] = []
    for raw in proc.stdout.split(b"\x00"):
        if not raw:
            continue
        try:
            rel = raw.decode("utf-8").replace("\\", "/")
        except UnicodeDecodeError:
            continue
        parts = rel.split("/")
        if not rel or os.path.isabs(rel) or ".." in parts or any(part in IGNORED_DIRS for part in parts[:-1]):
            continue
        if detect_language(rel) is None:
            continue
        full = os.path.join(root, rel)
        if is_blocked_sensitive_path(full):
            continue
        try:
            st = os.lstat(full)
        except OSError:
            continue
        if not stat.S_ISREG(st.st_mode):
            continue
        if st.st_size > MAX_INDEX_FILE_BYTES:
            continue
        results.append((rel, full, st.st_mtime_ns, st.st_size))
    results.sort(key=lambda item: item[0])
    return results


def _iter_source_files(root: str) -> Iterator[tuple[str, str, int, int]]:
    """Gitignore-aware file walker (git ls-files fast path) with os.scandir fallback."""
    git_files = _iter_git_source_files(root)
    if git_files is not None:
        yield from git_files
        return

    stack: list[tuple[str, str]] = [(root, "")]
    while stack:
        cur_dir, rel_prefix = stack.pop()
        try:
            with os.scandir(cur_dir) as it:
                entries = sorted(it, key=lambda e: e.name)
        except OSError:
            continue
        subdirs: list[tuple[str, str]] = []
        for entry in entries:
            name = entry.name
            rel = f"{rel_prefix}/{name}" if rel_prefix else name
            try:
                if entry.is_dir(follow_symlinks=False):
                    if name not in IGNORED_DIRS:
                        subdirs.append((entry.path, rel))
                    continue
                if not entry.is_file(follow_symlinks=False):
                    continue
            except OSError:
                continue
            if detect_language(rel) is None or is_blocked_sensitive_path(entry.path):
                continue
            try:
                st = entry.stat(follow_symlinks=False)
            except OSError:
                continue
            if st.st_size > MAX_INDEX_FILE_BYTES:
                continue
            yield rel, entry.path, st.st_mtime_ns, st.st_size
        for sub in reversed(subdirs):
            stack.append(sub)


def _build_fts_query(tokens: list[str]) -> str:
    safe = [re.sub(r"[^a-z0-9_]", "", t) for t in tokens]
    safe = [t for t in safe if len(t) >= 2]
    if not safe:
        return ""
    return " OR ".join(f'"{t}"*' for t in safe[:12])


class CodeIndexer:
    """SQLite-backed incremental workspace symbol, import, FTS5, and shingle indexer."""

    def __init__(self, state_dir: Path | None = None) -> None:
        self.state_dir = state_dir or DEFAULT_INDEX_DIR
        self.state_dir.mkdir(parents=True, exist_ok=True)

    def _db_path(self, project_dir: str) -> Path:
        key = hashlib.sha256(os.path.realpath(project_dir).encode("utf-8")).hexdigest()[:16]
        return self.state_dir / f"{key}.sqlite"

    def _init_schema(self, conn: sqlite3.Connection) -> None:
        ver = conn.execute("PRAGMA user_version").fetchone()[0]
        if ver != SCHEMA_VERSION:
            conn.executescript(
                """
                DROP TABLE IF EXISTS files;
                DROP TABLE IF EXISTS symbols;
                DROP TABLE IF EXISTS symbols_fts;
                DROP TABLE IF EXISTS imports;
                DROP TABLE IF EXISTS import_symbols;
                DROP TABLE IF EXISTS shingles;
                """
            )
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS files (
                rel_path TEXT PRIMARY KEY,
                language TEXT NOT NULL,
                mtime_ns INTEGER NOT NULL,
                size INTEGER NOT NULL,
                shingle_count INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS symbols (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                rel_path TEXT NOT NULL,
                language TEXT NOT NULL,
                kind TEXT NOT NULL,
                name TEXT NOT NULL,
                signature TEXT NOT NULL,
                start_line INTEGER NOT NULL,
                end_line INTEGER NOT NULL,
                exported INTEGER NOT NULL,
                doc TEXT NOT NULL,
                search_tokens TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_symbols_path ON symbols(rel_path);
            CREATE INDEX IF NOT EXISTS idx_symbols_name ON symbols(name);
            CREATE INDEX IF NOT EXISTS idx_symbols_exported ON symbols(exported);
            CREATE TABLE IF NOT EXISTS imports (
                rel_path TEXT NOT NULL,
                target TEXT NOT NULL,
                line INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_imports_path ON imports(rel_path);
            CREATE INDEX IF NOT EXISTS idx_imports_target ON imports(target);
            CREATE TABLE IF NOT EXISTS import_symbols (
                rel_path TEXT NOT NULL,
                symbol_name TEXT NOT NULL,
                target TEXT NOT NULL,
                line INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_impsym_path ON import_symbols(rel_path);
            CREATE INDEX IF NOT EXISTS idx_impsym_name ON import_symbols(symbol_name);
            CREATE TABLE IF NOT EXISTS shingles (
                hash TEXT NOT NULL,
                rel_path TEXT NOT NULL,
                language TEXT NOT NULL,
                line INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_shingles_lang_hash ON shingles(language, hash);
            CREATE INDEX IF NOT EXISTS idx_shingles_path ON shingles(rel_path);
            CREATE TABLE IF NOT EXISTS index_meta (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );
            """
        )
        if _has_fts5():
            conn.execute(
                """
                CREATE VIRTUAL TABLE IF NOT EXISTS symbols_fts USING fts5(
                    name, signature, doc, rel_path, search_tokens,
                    content='symbols', content_rowid='id'
                )
                """
            )
        conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")

    def _connect(self, project_dir: str) -> sqlite3.Connection:
        db_file = self._db_path(project_dir)
        db_key = str(db_file)
        conn = sqlite3.connect(db_key, timeout=10.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA synchronous=NORMAL")
        conn.execute("PRAGMA temp_store=MEMORY")
        conn.execute("PRAGMA cache_size=-16000")
        if db_key not in _SCHEMA_READY or not db_file.exists():
            conn.execute("PRAGMA journal_mode=WAL")
            self._init_schema(conn)
            conn.execute(
                "INSERT OR REPLACE INTO index_meta (key, value) VALUES ('project_dir', ?)",
                (os.path.realpath(project_dir),),
            )
            conn.commit()
            _SCHEMA_READY.add(db_key)
        return conn

    def _delete_file_rows(self, conn: sqlite3.Connection, rel_path: str) -> None:
        if _has_fts5():
            old_rows = conn.execute(
                "SELECT id, name, signature, doc, rel_path, search_tokens FROM symbols WHERE rel_path = ?",
                (rel_path,),
            ).fetchall()
            if old_rows:
                conn.executemany(
                    "INSERT INTO symbols_fts(symbols_fts, rowid, name, signature, doc, rel_path, search_tokens) VALUES('delete', ?, ?, ?, ?, ?, ?)",
                    [(r["id"], r["name"], r["signature"], r["doc"], r["rel_path"], r["search_tokens"]) for r in old_rows],
                )
        conn.execute("DELETE FROM symbols WHERE rel_path = ?", (rel_path,))
        conn.execute("DELETE FROM imports WHERE rel_path = ?", (rel_path,))
        conn.execute("DELETE FROM import_symbols WHERE rel_path = ?", (rel_path,))
        conn.execute("DELETE FROM shingles WHERE rel_path = ?", (rel_path,))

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
        lang, symbols, imports = extract_file_intel_detailed(rel_path, source)
        if lang is None:
            return False

        shingles = _line_shingles(source, window=SHINGLE_WINDOW)
        unique_shingles: dict[str, int] = {}
        for ln, dg in shingles:
            unique_shingles.setdefault(dg, ln)

        self._delete_file_rows(conn, rel_path)
        conn.execute(
            "INSERT OR REPLACE INTO files (rel_path, language, mtime_ns, size, shingle_count) VALUES (?, ?, ?, ?, ?)",
            (rel_path, lang, mtime_ns, size, len(unique_shingles)),
        )
        if symbols:
            fts_enabled = _has_fts5()
            for s in symbols:
                toks = " ".join(split_identifier_tokens(f"{s.name} {s.signature} {s.doc} {s.rel_path}"))
                cur = conn.execute(
                    """
                    INSERT INTO symbols (rel_path, language, kind, name, signature, start_line, end_line, exported, doc, search_tokens)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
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
                        toks,
                    ),
                )
                if fts_enabled:
                    conn.execute(
                        "INSERT INTO symbols_fts(rowid, name, signature, doc, rel_path, search_tokens) VALUES (?, ?, ?, ?, ?, ?)",
                        (cur.lastrowid, s.name, s.signature, s.doc, s.rel_path, toks),
                    )
        if imports:
            conn.executemany(
                "INSERT INTO imports (rel_path, target, line) VALUES (?, ?, ?)",
                [(rel_path, imp.target, imp.line) for imp in imports],
            )
            sym_rows = [
                (rel_path, sym_name, imp.target, imp.line)
                for imp in imports
                for sym_name in imp.names
            ]
            if sym_rows:
                conn.executemany(
                    "INSERT INTO import_symbols (rel_path, symbol_name, target, line) VALUES (?, ?, ?, ?)",
                    sym_rows,
                )
        if unique_shingles:
            conn.executemany(
                "INSERT INTO shingles (hash, rel_path, language, line) VALUES (?, ?, ?, ?)",
                [(dg, rel_path, lang, ln) for dg, ln in unique_shingles.items()],
            )
        return True

    def _sync_with_conn(self, conn: sqlite3.Connection, root: str) -> dict[str, Any]:
        existing = {
            row["rel_path"]: (row["mtime_ns"], row["size"])
            for row in conn.execute("SELECT rel_path, mtime_ns, size FROM files")
        }
        seen: set[str] = set()
        updated = 0
        for rel, full, mtime_ns, size in _iter_source_files(root):
            seen.add(rel)
            prev = existing.get(rel)
            if prev != (mtime_ns, size):
                if self._index_single_file(conn, rel, full, mtime_ns, size):
                    updated += 1

        removed_paths = [p for p in existing if p not in seen]
        for rel in removed_paths:
            self._delete_file_rows(conn, rel)
            conn.execute("DELETE FROM files WHERE rel_path = ?", (rel,))

        if updated or removed_paths:
            conn.commit()
        file_count = conn.execute("SELECT COUNT(*) FROM files").fetchone()[0]
        symbol_count = conn.execute("SELECT COUNT(*) FROM symbols").fetchone()[0]
        return {
            "indexed_files": file_count,
            "indexed_symbols": symbol_count,
            "updated_files": updated,
            "removed_files": len(removed_paths),
        }

    def sync_project(self, project_dir: str) -> dict[str, Any]:
        root = os.path.realpath(project_dir)
        conn = self._connect(root)
        try:
            return self._sync_with_conn(conn, root)
        finally:
            conn.close()

    def update_file(self, project_dir: str, rel_path: str) -> None:
        root = os.path.realpath(project_dir)
        rel = rel_path.replace(os.sep, "/")
        full = os.path.join(root, rel)
        conn = self._connect(root)
        try:
            if not os.path.isfile(full) or detect_language(rel) is None:
                self._delete_file_rows(conn, rel)
                conn.execute("DELETE FROM files WHERE rel_path = ?", (rel,))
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
        lang, symbols, imp_records = extract_file_intel_detailed(rel, source)
        self.update_file(root, rel)
        return {
            "file": rel,
            "language": lang or "unknown",
            "line_count": len(source.splitlines()),
            "imports": sorted({rec.target for rec in imp_records}),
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
        root = os.path.realpath(project_dir)
        tokens = split_identifier_tokens(query)
        norm_reusable = tuple(p.strip("/").replace("\\", "/") for p in reusable_paths if p.strip("/"))

        conn = self._connect(root)
        try:
            stats = self._sync_with_conn(conn, root)
            rows: list[sqlite3.Row] = []
            fts_query = _build_fts_query(tokens) if tokens else ""
            if fts_query and _has_fts5():
                try:
                    sql = (
                        "SELECT s.rel_path, s.language, s.kind, s.name, s.signature, "
                        "s.start_line, s.end_line, s.exported, s.doc, s.search_tokens, "
                        "bm25(symbols_fts) AS rank "
                        "FROM symbols_fts JOIN symbols s ON s.id = symbols_fts.rowid "
                        "WHERE symbols_fts MATCH ?"
                    )
                    if exported_only:
                        sql += " AND s.exported = 1"
                    sql += " ORDER BY rank LIMIT ?"
                    rows = conn.execute(sql, (fts_query, max(limit * 6, 120))).fetchall()
                except sqlite3.Error:
                    rows = []

            if not rows:
                sql = (
                    "SELECT rel_path, language, kind, name, signature, start_line, end_line, "
                    "exported, doc, search_tokens FROM symbols"
                )
                if exported_only:
                    sql += " WHERE exported = 1"
                rows = conn.execute(sql).fetchall()
        finally:
            conn.close()

        scored: list[tuple[float, dict[str, Any]]] = []
        for row in rows:
            rel = row["rel_path"]
            in_reusable = any(rel == rp or rel.startswith(rp + "/") for rp in norm_reusable)
            name_low = row["name"].lower()
            haystack = f"{name_low} {row['signature'].lower()} {row['doc'].lower()} {rel.lower()} {row['search_tokens']}"

            score = 20.0 if in_reusable else 0.0
            if tokens:
                matched = 0
                for tok in tokens:
                    if tok == name_low:
                        score += 55.0
                        matched += 1
                    elif tok in name_low:
                        score += 28.0
                        matched += 1
                    elif tok in row["search_tokens"]:
                        score += 18.0
                        matched += 1
                    elif tok in haystack:
                        score += 10.0
                        matched += 1
                if matched == 0:
                    continue
                if matched == len(tokens):
                    score += 15.0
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
        root = os.path.realpath(project_dir)
        clean_target = target.strip().replace("\\", "/")
        is_file_like = "/" in clean_target or Path(clean_target).suffix.lower() in LANGUAGE_BY_EXT
        stem = Path(clean_target).stem if is_file_like else clean_target.rsplit(".", 1)[-1]
        symbol_leaf = clean_target.rsplit(".", 1)[-1]
        namespace_prefix = (
            clean_target.rsplit(".", 1)[0]
            if (not is_file_like and "." in clean_target)
            else ""
        )

        conn = self._connect(root)
        try:
            stats = self._sync_with_conn(conn, root)
            defs = [
                dict(row)
                for row in conn.execute(
                    "SELECT rel_path, kind, name, signature, start_line, end_line FROM symbols "
                    "WHERE name = ? OR name = ? OR name LIKE ? OR doc = ? OR rel_path = ? LIMIT ?",
                    (clean_target, symbol_leaf, f"%.{symbol_leaf}", clean_target, clean_target, limit),
                ).fetchall()
            ]
            seen_edges: set[tuple[str, str, int]] = set()
            importers: list[dict[str, Any]] = []

            # 1. Exact named symbol imports (e.g. `from .policy import load_policy`, `import com.acme.OrderService`)
            if namespace_prefix:
                sym_rows = conn.execute(
                    "SELECT rel_path, target, line, symbol_name FROM import_symbols "
                    "WHERE symbol_name = ? AND target = ? LIMIT ?",
                    (symbol_leaf, clean_target, limit),
                ).fetchall()
            else:
                sym_rows = conn.execute(
                    "SELECT rel_path, target, line, symbol_name FROM import_symbols WHERE symbol_name = ? LIMIT ?",
                    (symbol_leaf, limit),
                ).fetchall()
            for row in sym_rows:
                if row["rel_path"] == clean_target:
                    continue
                edge = (row["rel_path"], row["target"], row["line"])
                if edge not in seen_edges:
                    seen_edges.add(edge)
                    importers.append(
                        {
                            "file": row["rel_path"],
                            "line": row["line"],
                            "import_target": row["target"],
                            "imported_symbol": row["symbol_name"],
                        }
                    )

            # 2. Module/path/namespace-level imports (including Java `import pkg.*;` and C# `using Namespace;`)
            if len(importers) < limit:
                if namespace_prefix:
                    mod_rows = conn.execute(
                        "SELECT rel_path, target, line FROM imports "
                        "WHERE target = ? OR target = ? OR target = ? LIMIT ?",
                        (clean_target, namespace_prefix, f"{namespace_prefix}.*", limit),
                    ).fetchall()
                else:
                    mod_rows = conn.execute(
                        "SELECT rel_path, target, line FROM imports WHERE target LIKE ? OR target LIKE ? LIMIT ?",
                        (f"%{clean_target}%", f"%{stem}%", limit),
                    ).fetchall()
                for row in mod_rows:
                    if row["rel_path"] == clean_target:
                        continue
                    edge = (row["rel_path"], row["target"], row["line"])
                    if edge not in seen_edges:
                        seen_edges.add(edge)
                        importers.append(
                            {
                                "file": row["rel_path"],
                                "line": row["line"],
                                "import_target": row["target"],
                            }
                        )
                        if len(importers) >= limit:
                            break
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
        min_ratio_floor: float = 0.10,
        filter_boilerplate: bool = True,
        reusable_paths: list[str] | tuple[str, ...] = DEFAULT_REUSABLE_PATHS,
        skip_sync: bool = False,
    ) -> list[dict[str, Any]]:
        """Detect structural/token overlap via SQLite inverted shingle index (zero candidate disk reads)."""
        root = os.path.realpath(project_dir)
        rel = rel_path.replace(os.sep, "/")
        lang = detect_language(rel)
        if lang is None:
            return []

        target_shingles = _line_shingles(source, window=SHINGLE_WINDOW)
        if not target_shingles:
            return []
        target_map: dict[str, int] = {}
        for ln, dg in target_shingles:
            target_map.setdefault(dg, ln)
        hashes = list(target_map.keys())
        norm_reusable = tuple(p.strip("/").replace("\\", "/") for p in reusable_paths if p.strip("/"))

        conn = self._connect(root)
        try:
            if not skip_sync:
                self._sync_with_conn(conn, root)

            # Language-agnostic IDF boilerplate filtering: ignore shingles appearing across
            # >= max(5, 25% of same-language files) so SwiftUI/React/Go/unittest boilerplate never drowns real duplicates.
            total_lang_row = conn.execute(
                "SELECT COUNT(*) AS c FROM files WHERE language = ?",
                (lang,),
            ).fetchone()
            total_lang_files = int(total_lang_row["c"]) if total_lang_row else 0
            boilerplate_hashes: set[str] = set()
            if filter_boilerplate and total_lang_files >= 5:
                doc_freq_limit = max(5, int(total_lang_files * 0.25))
                for start in range(0, len(hashes), 450):
                    chunk = hashes[start : start + 450]
                    placeholders = ",".join("?" for _ in chunk)
                    for row in conn.execute(
                        f"SELECT hash FROM shingles WHERE language = ? AND hash IN ({placeholders}) "
                        "GROUP BY hash HAVING COUNT(DISTINCT rel_path) >= ?",
                        (lang, *chunk, doc_freq_limit),
                    ).fetchall():
                        boilerplate_hashes.add(row["hash"])
            active_hashes = [h for h in hashes if h not in boilerplate_hashes] if boilerplate_hashes else hashes
            if not active_hashes:
                return []

            # Query inverted shingle index in chunks to stay well below SQLite's parameter limit
            hits_by_file: dict[str, list[tuple[str, int]]] = {}
            chunk_size = 450
            for start in range(0, len(active_hashes), chunk_size):
                chunk = active_hashes[start : start + chunk_size]
                placeholders = ",".join("?" for _ in chunk)
                rows = conn.execute(
                    f"SELECT rel_path, hash, line FROM shingles "
                    f"WHERE language = ? AND rel_path != ? AND hash IN ({placeholders})",
                    (lang, rel, *chunk),
                ).fetchall()
                for row in rows:
                    hits_by_file.setdefault(row["rel_path"], []).append((row["hash"], row["line"]))

            if not hits_by_file:
                return []

            cand_files = list(hits_by_file.keys())
            shingle_counts: dict[str, int] = {}
            for start in range(0, len(cand_files), chunk_size):
                chunk = cand_files[start : start + chunk_size]
                placeholders = ",".join("?" for _ in chunk)
                for row in conn.execute(
                    f"SELECT rel_path, shingle_count FROM files WHERE rel_path IN ({placeholders})",
                    tuple(chunk),
                ).fetchall():
                    shingle_counts[row["rel_path"]] = max(int(row["shingle_count"]), 1)
        finally:
            conn.close()

        findings: list[dict[str, Any]] = []
        min_blocks = max(3, min_lines - 1)
        for cand_rel, matched_pairs in hits_by_file.items():
            in_reusable = any(cand_rel == rp or cand_rel.startswith(rp + "/") for rp in norm_reusable)
            overlap_count = len(matched_pairs)
            cand_total = shingle_counts.get(cand_rel, overlap_count)
            denom = min(len(active_hashes), cand_total)
            ratio = overlap_count / max(denom, 1)
            if (
                ratio >= similarity_threshold
                or (overlap_count >= min_blocks and ratio >= min_ratio_floor)
                or (in_reusable and overlap_count >= 1 and ratio >= min_ratio_floor)
            ):
                matched_pairs.sort(key=lambda item: target_map.get(item[0], 0))
                first_hash, cand_line = matched_pairs[0]
                findings.append(
                    {
                        "existing_file": cand_rel,
                        "existing_line": cand_line,
                        "target_line": target_map[first_hash],
                        "similarity": round(min(ratio, 1.0), 2),
                        "matching_blocks": overlap_count,
                        "in_reusable_path": in_reusable,
                    }
                )

        findings.sort(key=lambda item: (0 if item["in_reusable_path"] else 1, -item["similarity"], -item["matching_blocks"]))
        return findings[:5]
