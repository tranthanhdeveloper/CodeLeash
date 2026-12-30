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
    is_csharp = lang == "csharp"
    allow_hash = lang in _HASH_COMMENT_LANGS
    allow_c_comments = not is_python
    nested_block = lang in _NESTED_BLOCK_COMMENT_LANGS
    allow_backtick = lang in _BACKTICK_STRING_LANGS
    allow_triple = lang in _TRIPLE_QUOTE_LANGS or lang is None

    at_line_start = True
    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""

        # C# preprocessor directive line (#if, #region, #pragma, #nullable, etc.)
        if is_csharp and ch == "#" and at_line_start:
            while i < n and source[i] != "\n":
                out.append(" ")
                i += 1
            continue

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
            at_line_start = False
            continue

        # C# verbatim string literal: @"...", $@"...", @$"..." (escaped quote is "", backslash is literal)
        if is_csharp and (
            (ch == "@" and nxt == '"')
            or (ch == "$" and nxt == "@" and i + 2 < n and source[i + 2] == '"')
            or (ch == "@" and nxt == "$" and i + 2 < n and source[i + 2] == '"')
        ):
            is_interp = not (ch == "@" and nxt == '"')
            prefix_len = 2 if not is_interp else 3
            for k in range(prefix_len - 1):
                out.append(" ")
            out.append('"')
            i += prefix_len
            brace_depth = 0
            while i < n:
                c = source[i]
                if is_interp and c == "{":
                    if i + 1 < n and source[i + 1] == "{":
                        out.append(" ")
                        out.append(" ")
                        i += 2
                        continue
                    brace_depth += 1
                    out.append(" ")
                    i += 1
                elif is_interp and c == "}" and brace_depth > 0:
                    brace_depth -= 1
                    out.append(" ")
                    i += 1
                elif brace_depth > 0 and c == '"':
                    # Inner string literal inside interpolation expression (e.g. $@"{dict["key"]}")
                    out.append(" ")
                    i += 1
                    while i < n:
                        ic = source[i]
                        if ic == "\\" and i + 1 < n:
                            out.append(" ")
                            out.append("\n" if source[i + 1] == "\n" else " ")
                            i += 2
                        elif ic == '"':
                            out.append(" ")
                            i += 1
                            break
                        elif ic == "\n":
                            out.append("\n")
                            i += 1
                        else:
                            out.append(" ")
                            i += 1
                elif brace_depth == 0 and c == '"' and i + 1 < n and source[i + 1] == '"':
                    out.append(" ")
                    out.append(" ")
                    i += 2
                elif brace_depth == 0 and c == '"':
                    out.append('"')
                    i += 1
                    break
                elif c == "\n":
                    out.append("\n")
                    i += 1
                else:
                    out.append(" ")
                    i += 1
            at_line_start = False
            continue

        # C# multi-quote raw string literal: """...""", $"""...""", $$"""...""", """"...""""
        if is_csharp and (ch == '"' or ch == "$"):
            scan = i
            while scan < n and source[scan] == "$":
                scan += 1
            q_start = scan
            while scan < n and source[scan] == '"':
                scan += 1
            q_len = scan - q_start
            if q_len >= 3:
                # Handle empty single-line raw string literal (e.g. """""") without scanning to EOF
                if q_len >= 6 and q_len % 2 == 0 and (scan >= n or source[scan] != "\n"):
                    for _ in range(q_start - i):
                        out.append(" ")
                    out.append('"')
                    for _ in range(q_len - 2):
                        out.append(" ")
                    out.append('"')
                    i = scan
                    at_line_start = False
                    continue
                for _ in range(q_start - i):
                    out.append(" ")
                out.append('"')
                for _ in range(q_len - 1):
                    out.append(" ")
                i = scan
                closing = '"' * q_len
                while i < n:
                    if source[i : i + q_len] == closing:
                        for _ in range(q_len - 1):
                            out.append(" ")
                        out.append('"')
                        i += q_len
                        break
                    elif source[i] == "\n":
                        out.append("\n")
                        i += 1
                    else:
                        out.append(" ")
                        i += 1
                at_line_start = False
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
            at_line_start = False
            continue

        # Single/double-quoted string: "..." or '...'
        if ch in ('"', "'"):
            # In Rust, single quote can be a lifetime ('a, 'static) rather than a char literal
            if lang == "rust" and ch == "'":
                if i + 2 < n and source[i + 2] != "'" and source[i + 1] != "\\":
                    out.append(ch)
                    i += 1
                    at_line_start = False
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
            at_line_start = False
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
            at_line_start = False
            continue

        out.append(ch)
        if ch == "\n":
            at_line_start = True
        elif ch not in (" ", "\t", "\r"):
            at_line_start = False
        i += 1

    return "".join(out)
