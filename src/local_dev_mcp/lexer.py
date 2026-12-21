"""Zero-dependency line-preserving code sanitizer and identifier tokenizer."""

from __future__ import annotations

import re

_IDENT_SPLIT_RE = re.compile(
    r"[A-Z]+(?=[A-Z][a-z]|\b)|[A-Z]?[a-z]+|[A-Z]+|[0-9]+"
)

_NESTED_BLOCK_COMMENT_LANGS = frozenset({"swift", "rust"})
_BACKTICK_STRING_LANGS = frozenset({"javascript", "typescript", "go"})
_TRIPLE_QUOTE_LANGS = frozenset({"python", "swift", "kotlin", "dart", "java", "csharp"})
_HASH_COMMENT_LANGS = frozenset({"python", "php"})


def split_identifier_tokens(text: str) -> list[str]:
    """Split camelCase, PascalCase, snake_case, kebab-case, and acronyms into lowercase search tokens."""
    if not text:
        return []
    tokens: list[str] = []
    seen: set[str] = set()
    for m in _IDENT_SPLIT_RE.finditer(text):
        tok = m.group(0).lower()
        if len(tok) >= 2 and tok not in seen:
            seen.add(tok)
            tokens.append(tok)
    return tokens


def strip_comments_and_strings(source: str, lang: str | None) -> str:
    """Replace comments and string literal contents with spaces while preserving exact line numbers.

    Preserving every '\\n' guarantees 1-indexed line numbers remain identical to the original source,
    eliminating false positives inside strings/comments and false negatives after URLs like 'https://...'.
    """
    if not source:
        return ""

    n = len(source)
    out: list[str] = []
    i = 0

    is_python = lang == "python"
    allow_hash = lang in _HASH_COMMENT_LANGS
    allow_c_comments = not is_python
    nested_block = lang in _NESTED_BLOCK_COMMENT_LANGS
    allow_backtick = lang in _BACKTICK_STRING_LANGS
    allow_triple = lang in _TRIPLE_QUOTE_LANGS or lang is None

    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""

        # Line comment: # (Python / PHP)
        if ch == "#" and allow_hash:
            while i < n and source[i] != "\n":
                out.append(" ")
                i += 1
            continue

        # Line comment: // (C-family, JS/TS, Swift, Go, Rust, etc.)
        if allow_c_comments and ch == "/" and nxt == "/":
            while i < n and source[i] != "\n":
                out.append(" ")
                i += 1
            continue

        # Block comment: /* ... */ (supports nesting in Swift & Rust)
        if allow_c_comments and ch == "/" and nxt == "*":
            out.append(" ")
            out.append(" ")
            i += 2
            depth = 1
            while i < n and depth > 0:
                c = source[i]
                c2 = source[i + 1] if i + 1 < n else ""
                if nested_block and c == "/" and c2 == "*":
                    depth += 1
                    out.append(" ")
                    out.append(" ")
                    i += 2
                elif c == "*" and c2 == "/":
                    depth -= 1
                    out.append(" ")
                    out.append(" ")
                    i += 2
                elif c == "\n":
                    out.append("\n")
                    i += 1
                else:
                    out.append(" ")
                    i += 1
            continue

        # Triple-quoted string: """...""" or '''...'''
        if allow_triple and ch in ('"', "'") and source[i : i + 3] == ch * 3:
            quote3 = ch * 3
            out.append(ch)
            out.append(" ")
            out.append(" ")
            i += 3
            while i < n:
                if source[i] == "\\" and i + 1 < n:
                    out.append(" ")
                    out.append("\n" if source[i + 1] == "\n" else " ")
                    i += 2
                elif source[i : i + 3] == quote3:
                    out.append(" ")
                    out.append(" ")
                    out.append(ch)
                    i += 3
                    break
                elif source[i] == "\n":
                    out.append("\n")
                    i += 1
                else:
                    out.append(" ")
                    i += 1
            continue

        # Single/double-quoted string: "..." or '...'
        if ch in ('"', "'"):
            # In Rust, single quote can be a lifetime ('a, 'static) rather than a char literal
            if lang == "rust" and ch == "'":
                if i + 2 < n and source[i + 2] != "'" and source[i + 1] != "\\":
                    out.append(ch)
                    i += 1
                    continue
            quote = ch
            out.append(quote)
            i += 1
            while i < n:
                c = source[i]
                if c == "\\" and i + 1 < n:
                    out.append(" ")
                    out.append("\n" if source[i + 1] == "\n" else " ")
                    i += 2
                elif c == quote:
                    out.append(quote)
                    i += 1
                    break
                elif c == "\n":
                    # Unterminated single-line string; stop at newline so we don't swallow rest of file
                    out.append("\n")
                    i += 1
                    break
                else:
                    out.append(" ")
                    i += 1
            continue

        # Backtick template/raw string: `...`
        if allow_backtick and ch == "`":
            out.append("`")
            i += 1
            while i < n:
                c = source[i]
                if c == "\\" and lang != "go" and i + 1 < n:
                    out.append(" ")
                    out.append("\n" if source[i + 1] == "\n" else " ")
                    i += 2
                elif c == "`":
                    out.append("`")
                    i += 1
                    break
                elif c == "\n":
                    out.append("\n")
                    i += 1
                else:
                    out.append(" ")
                    i += 1
            continue

        out.append(ch)
        i += 1

    return "".join(out)
