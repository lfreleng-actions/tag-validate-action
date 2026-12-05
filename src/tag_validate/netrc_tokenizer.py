# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation

"""
Lexical analysis for .netrc file content.

Turns raw .netrc text into a flat token list, handling comments and
the quoted-string form introduced in curl 7.84.0. Newline tokens are
preserved so the parser can detect the blank line that terminates a
``macdef`` section.
"""

from __future__ import annotations

import re

# Regex for quoted strings with escape sequences
QUOTED_STRING_PATTERN = re.compile(r'"(?:[^"\\]|\\.)*"')

# Escape sequences recognised inside quoted netrc values, mapped to the
# character they produce. Sequences absent from this table are preserved
# verbatim (backslash included), so adding support for a new escape is a
# one-line data change rather than another branch.
_ESCAPE_REPLACEMENTS = {
    '"': '"',
    "n": "\n",
    "r": "\r",
    "t": "\t",
    "\\": "\\",
}

# Splits a line into quoted strings, whitespace runs, and bare text. A
# lone '"' that opens no complete quoted string is bare text.
_LINE_PART_PATTERN = re.compile(
    rf"(?P<quoted>{QUOTED_STRING_PATTERN.pattern})|(?P<space>\s+)|[^\s\"]+|\""
)


def unescape_quoted_string(s: str) -> str:
    """
    Unescape a quoted string from netrc format.

    Handles escape sequences: \\", \\n, \\r, \\t

    Args:
        s: Quoted string including surrounding quotes.

    Returns:
        Unescaped string content without quotes.
    """
    # Remove surrounding quotes
    inner = s[1:-1]
    # Process escape sequences
    result: list[str] = []
    i = 0
    while i < len(inner):
        if inner[i] == "\\" and i + 1 < len(inner):
            escape = inner[i : i + 2]
            # Unknown escapes fall back to the raw two-character sequence.
            result.append(_ESCAPE_REPLACEMENTS.get(inner[i + 1], escape))
            i += 2
        else:
            result.append(inner[i])
            i += 1
    return "".join(result)


def strip_inline_comment(text: str) -> str:
    """Strip inline comment from a line, respecting quotes."""
    if "#" not in text:
        return text
    in_quotes = False
    escaped = False
    for i, char in enumerate(text):
        if escaped:
            escaped = False
        elif in_quotes:
            # Inside quotes a backslash escapes the next character, so
            # `\\"` is an escaped backslash followed by the closing quote.
            if char == "\\":
                escaped = True
            elif char == '"':
                in_quotes = False
        elif char == '"':
            if i == 0 or text[i - 1] != "\\":
                in_quotes = True
        elif char == "#":
            return text[:i]
    return text


def _strip_comments(content: str) -> list[str]:
    """Return content lines with comments removed.

    Whole-line comments collapse to an empty string so that the blank-line
    bookkeeping used for macdef parsing stays intact.
    """
    lines: list[str] = []
    for raw_line in content.splitlines():
        # Strip leading whitespace to check for comment
        stripped = raw_line.lstrip()
        if stripped.startswith("#"):
            # Preserve blank line marker for macdef parsing
            lines.append("")
            continue
        # Handle inline comments
        lines.append(strip_inline_comment(raw_line))
    return lines


def _split_line(line: str) -> list[str]:
    """Split one comment-free line into tokens.

    A token is a run of non-whitespace text in which quoted strings,
    whitespace included, are unescaped in place. Bare text is kept
    verbatim.
    """
    tokens: list[str] = []
    parts: list[str] | None = None
    for match in _LINE_PART_PATTERN.finditer(line):
        if match.group("space") is not None:
            if parts is not None:
                tokens.append("".join(parts))
                parts = None
            continue
        if parts is None:
            parts = []
        text = match.group(0)
        if match.group("quoted") is not None:
            text = unescape_quoted_string(text)
        parts.append(text)
    if parts is not None:
        tokens.append("".join(parts))
    return tokens


def tokenize(content: str) -> list[str]:
    """
    Tokenize netrc content, handling quoted strings.

    Preserves newline tokens ("\n") to support proper macdef parsing.
    Per netrc spec, macdef sections end at a blank line (two consecutive
    newlines), so we need to preserve newline information.

    Args:
        content: Raw netrc file content.

    Returns:
        List of tokens, including "\n" tokens for line boundaries.
    """
    tokens: list[str] = []
    for line in _strip_comments(content):
        tokens.extend(_split_line(line))
        # Add newline token to mark end of line
        tokens.append("\n")

    return tokens


__all__ = [
    "QUOTED_STRING_PATTERN",
    "strip_inline_comment",
    "tokenize",
    "unescape_quoted_string",
]
