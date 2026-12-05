# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation

"""Fuzz harness: .netrc tokenizing, parsing and host lookup.

Targets and their contracts, from the docstrings:

- ``NetrcParser(content)`` parses machine, login, password and
  default tokens, with quoted strings and the escapes "\\\\\\"", "\\\\n",
  "\\\\r", "\\\\t" (curl 7.84.0). It raises ``NetrcParseError`` for
  content it cannot parse and nothing else.
- ``get_credentials(machine)`` returns the credentials for a machine,
  looked up without regard to case, and "Falls back to default entry
  if no specific match". ``machines`` lists every machine with an
  entry; ``has_default`` says whether a default entry exists.
- ``unescape_quoted_string`` and ``tokenize`` invert the quoting the
  harness writes, and ``tokenize`` ends each line with a "\\n" token.
- ``_normalize_host_for_netrc_lookup(host)`` strips scheme, path and
  port and returns the hostname "in lowercase".

Input layout: byte 0 holds flags, the rest is UTF-8 text with invalid
bytes mapped to lone surrogates. The raw text is parsed as a .netrc
file. The planted checks cut the text on "|" into machine, login and
password triples and write them as a .netrc file with every value
quoted.

Known limits the harness keeps out of its planted files: a value that
unescapes to exactly "\\n" collides with the tokenizer's line marker,
and characters ``str.splitlines`` treats as line breaks cannot appear
inside a quoted value. A machine name with leading or trailing
whitespace is listed in ``machines`` but cannot be looked up, because
``get_credentials`` strips its argument and not the stored name.

Run: ``python tests/fuzz/fuzz_netrc.py [libFuzzer options]``.
"""

from __future__ import annotations

import sys
from pathlib import Path

_HERE = Path(__file__).resolve().parent
for _path in (_HERE, _HERE.parents[1] / "src"):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

from fuzz_support import decode, run  # noqa: E402

from tag_validate.netrc_parser import NetrcParser  # noqa: E402
from tag_validate.netrc_tokenizer import (  # noqa: E402
    tokenize,
    unescape_quoted_string,
)
from tag_validate.netrc_types import (  # noqa: E402
    NetrcCredentials,
    NetrcParseError,
    _normalize_host_for_netrc_lookup,
)

FLAG_DEFAULT = 0x01
FLAG_SPLIT_LINES = 0x02
FLAG_COMMENTS = 0x04

ABSENT = "absent\x00host"
_LINE_BREAKS = "\n\r\x0b\x0c\x1c\x1d\x1e\x85\u2028\u2029"
_QUOTE_ESCAPES = str.maketrans(
    {"\\": "\\\\", '"': '\\"', "\n": "\\n", "\r": "\\r", "\t": "\\t"}
)
_HOST_CHARS = frozenset(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-"
)

Expected = tuple[dict[str, NetrcCredentials], NetrcCredentials | None]


def quote(value: str) -> str:
    """Write ``value`` as a quoted .netrc string."""
    return '"' + value.translate(_QUOTE_ESCAPES) + '"'


def ascii_swapcase(text: str) -> str:
    """Swap the case of ASCII letters only."""
    return "".join(c.swapcase() if c.isascii() else c for c in text)


def parse(content: str) -> NetrcParser | NetrcParseError:
    """Parse ``content``, keeping the documented error as a value."""
    try:
        return NetrcParser(content)
    except NetrcParseError as error:
        return error


def absent_name(machines: list[str]) -> str:
    """A lookup name that matches none of ``machines``."""
    name = ABSENT
    while name in machines:
        name += "_"
    return name


def check_parser(parser: NetrcParser | NetrcParseError) -> None:
    """Every listed machine resolves to a complete entry of its own."""
    if isinstance(parser, NetrcParseError):
        return
    entries = [parser.get_credentials(name) for name in parser.machines]
    for name, creds in zip(parser.machines, entries, strict=True):
        if name != name.strip():
            continue
        assert creds is not None, f"listed machine {name!r} has no entry"
        assert creds.machine.lower() == name, f"{name!r} gave {creds.machine!r}"
    default = parser.get_credentials(absent_name(parser.machines))
    assert (default is not None) is parser.has_default, "has_default disagrees"
    for creds in [*entries, default]:
        if creds is not None:
            assert creds.login and creds.password, f"incomplete entry {creds!r}"
            assert "\n" not in (creds.login, creds.password), "line marker as value"


def _clean(value: str) -> str:
    return "".join("_" if c in _LINE_BREAKS else c for c in value)


def plant_netrc(flags: int, text: str) -> tuple[str, Expected, list[str]]:
    """Write a .netrc file from ``text`` and the entries it must give.

    Returns the content, the expected entries keyed by lowercased name
    with the expected default, and the names written.
    """
    fields = [_clean(field) for field in text.split("|")]
    fields += [""] * (-len(fields) % 3)
    triples = [tuple(fields[i : i + 3]) for i in range(0, len(fields), 3)]
    entries: dict[str, NetrcCredentials] = {}
    names: list[str] = []
    lines: list[str] = []
    sep = "\n" if flags & FLAG_SPLIT_LINES else " "
    for name, login, password in triples:
        name = name.strip()
        if not name or name.lower() != name.lower().strip():
            name = "h"
        names.append(name)
        if flags & FLAG_COMMENTS:
            lines.append(f"# {name}")
        lines.append(
            sep.join(
                [
                    "machine",
                    quote(name),
                    "login",
                    quote(login),
                    "password",
                    quote(password) + (" # note" if flags & FLAG_COMMENTS else ""),
                ]
            )
        )
        if login and password:
            entries[name.lower()] = NetrcCredentials(name, login, password)
    default = None
    if flags & FLAG_DEFAULT:
        _, login, password = triples[-1]
        lines.append(f"default login {quote(login)} password {quote(password)}")
        if login and password:
            default = NetrcCredentials("default", login, password)
    return "\n".join(lines) + "\n", (entries, default), names


def check_planted_netrc(
    expected: Expected, names: list[str], parser: NetrcParser | NetrcParseError
) -> None:
    """A planted file gives exactly its planted entries and default."""
    entries, default = expected
    assert isinstance(parser, NetrcParser), f"planted file raised {parser!r}"
    assert parser.machines == list(entries), f"{parser.machines} != {list(entries)}"
    assert parser.has_default is (default is not None)
    for name in [*names, ABSENT]:
        want = entries.get(name.lower(), default)
        for lookup in (name, ascii_swapcase(name)):
            got = parser.get_credentials(lookup)
            assert got == want, f"{lookup!r}: {got!r} != {want!r}"


def check_round_trip(
    values: list[str], unescaped: list[str], tokens: list[str]
) -> None:
    """Quoted values unescape, and tokenize, back to themselves."""
    assert unescaped == values, f"{unescaped!r} != {values!r}"
    assert tokens == [*values, "\n"], f"{tokens!r} != {values!r}"


def check_host(result: str) -> None:
    """A normalized host is lowercase with no path."""
    assert result == result.lower(), f"{result!r} is not lowercase"
    assert "/" not in result, f"{result!r} keeps a path"


def plant_host(text: str) -> tuple[str, str]:
    """Build a URL from ``text`` and the host it must normalize to."""
    host = "".join(c for c in text[:40] if c in _HOST_CHARS) or "h"
    port = "".join(c for c in text[40:46] if c.isascii() and c.isdigit())
    url = f"https://{host}{':' + port if port else ''}/{text[46:]}"
    return url, host.lower()


def check_planted_host(expected: str, result: str) -> None:
    """A planted URL normalizes to exactly its planted host."""
    assert result == expected, f"{result!r} != {expected!r}"


def check(data: bytes) -> None:
    """Fuzz entry point: raise when a target breaks its contract."""
    flags = data[0] if data else 0
    text = decode(data[1:])

    check_parser(parse(text))
    content, expected, names = plant_netrc(flags, text)
    check_planted_netrc(expected, names, parse(content))

    values = [_clean(field) for field in text.split("|")]
    quoted = [quote(value) for value in values]
    check_round_trip(
        values,
        [unescape_quoted_string(item) for item in quoted],
        tokenize(" ".join(quoted) + "\n"),
    )

    check_host(_normalize_host_for_netrc_lookup(text))
    url, host = plant_host(text)
    check_planted_host(host, _normalize_host_for_netrc_lookup(url))


SEEDS: tuple[bytes, ...] = (
    b"\x00gerrit.example.org|alice|s3cret",
    b'\x01Host|u|p|other|"q"|#x',
    b"\x02a b|\\|\t",
    b"\x04h|a\\|#x",
    b"\x07H|x|y|h|z|w",
    b"\x00\x00QUOTED0\x00|u|p",
    b'\x00machine h login "\\x00QUOTED0\\x00" password "p" x\x00QUOTED0\x00',
    b'\x00machine h login "a\\\\" password "#x"\n',
    b'\x00machine h login "\\n" password p\n',
    b'\x00machine " h " login u password p\ndefault login d password e',
    b"\x00machine h macdef m\nline\n\nlogin u password p",
    b"\x00machine absent\x00host login u password p\n",
    b"\x00machine",
    b"\x00default login",
    b"\x01|||",
    b"\x00https://GERRIT.example.org:8080/r/a|b",
    b"\x00\xff\xfe|\xc4\xb0|\xe2\x80\xa8",
    b"\x00" + b"9" * 4301,
)


def main() -> None:
    """Fuzz from the command line under Atheris."""
    import atheris

    run(atheris, check, SEEDS, sys.argv)


if __name__ == "__main__":
    main()
