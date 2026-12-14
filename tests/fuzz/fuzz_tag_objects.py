# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation

"""Fuzz harness: tag locations, tag objects and SSH signatures.

Targets and their contracts, from the docstrings:

- ``fingerprint_from_ssh_signature(armoured)`` returns the fingerprint
  "as ``"SHA256:..."``, or None unless the last signature block whose
  header starts a line is a complete, well-formed SSH signature block".
  OpenSSH's SHA256 fingerprint "is the
  base64-encoded SHA256 digest of the wire-format public key, with
  padding stripped". The harness plants a public key and requires that
  exact fingerprint back, computed with hashlib.
- ``TagOperations.parse_tag_location(location)`` supports
  "owner/repo@tag", "https://github.com/owner/repo@tag" and
  "https://github.com/owner/repo.git@tag", and "Raises:
  TagLocationError: If location format is invalid". Owner and repo
  keep their pattern's character sets, and an accepted location is
  rebuilt from the parts. The pattern's ``$`` also accepts one
  trailing newline, which is dropped; the harness models that rather
  than asserting against it.
- ``_extract_tagger_info``, ``_extract_tag_date`` and
  ``_extract_tag_message`` return the tagger's name and email, an
  "ISO 8601 timestamp or None", and the message after "the header
  lines ... and the blank line". None of them documents an exception.

Input layout: byte 0 holds flags, the rest is UTF-8 text with invalid
bytes mapped to lone surrogates. Every check runs on the raw text; the
planted checks also cut the text on "|" into owner, repo, tag, tagger
name, email, timestamp and message fields.

Run: ``python tests/fuzz/fuzz_tag_objects.py [libFuzzer options]``.
"""

from __future__ import annotations

import base64
import hashlib
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import TypeAlias

_HERE = Path(__file__).resolve().parent
for _path in (_HERE, _HERE.parents[1] / "src"):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

from fuzz_support import (  # noqa: E402
    decode,
    int_digit_limit,
    run,
)

from tag_validate.signature_ssh import fingerprint_from_ssh_signature  # noqa: E402
from tag_validate.tag_operations import (  # noqa: E402
    TagLocationError,
    TagOperations,
)

_OPS = TagOperations()
_HEADER = "-----BEGIN SSH SIGNATURE-----"
_FOOTER = "-----END SSH SIGNATURE-----"
_SIGNATURE_HEADERS = (
    "-----BEGIN PGP SIGNATURE-----",
    "-----BEGIN PGP MESSAGE-----",
    "-----BEGIN SIGNED MESSAGE-----",
    _HEADER,
)
_B64_CHARS = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
)
_OWNER_CHARS = frozenset(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-"
)
_REPO_CHARS = _OWNER_CHARS | {"."}
_NAME_CHARS = _OWNER_CHARS | {" ", ".", "'"}
_EMAIL_CHARS = _OWNER_CHARS | {"@", ".", "+"}
_URL_PREFIXES = ("", "https://github.com/", "http://github.com/")
_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)

FLAG_TRUNCATE_KEY = 0x01
FLAG_URL_PREFIX = 0x06
FLAG_GIT_SUFFIX = 0x08
FLAG_EMPTY_KEY = 0x10

LocationResult: TypeAlias = "tuple[str, str, str] | TagLocationError"


def check_fingerprint_shape(fingerprint: str | None) -> None:
    """A fingerprint is None or SHA256: plus 43 unpadded base64 characters."""
    if fingerprint is None:
        return
    prefix, digest = fingerprint[:7], fingerprint[7:]
    assert prefix == "SHA256:", f"bad prefix in {fingerprint!r}"
    assert len(digest) == 43, f"digest length {len(digest)}"
    assert set(digest) <= _B64_CHARS, f"non-base64 digest {digest!r}"


def plant_signature(flags: int, payload: bytes, text: str) -> tuple[str, str | None]:
    """Wrap a public key taken from ``payload`` in an armoured signature.

    Returns the armoured text and the fingerprint it must yield.
    """
    half = len(payload) // 2
    key = b"" if flags & FLAG_EMPTY_KEY else payload[:half]
    rest = payload[half:]
    declared = len(key) + len(rest) + 1 if flags & FLAG_TRUNCATE_KEY else len(key)
    blob = b"SSHSIG" + b"\x00\x00\x00\x01" + declared.to_bytes(4, "big") + key + rest
    encoded = base64.b64encode(blob).decode("ascii")
    lines = [encoded[i : i + 70] for i in range(0, len(encoded), 70)]
    lead = text[:40]
    body = "\n".join([_HEADER, *lines, _FOOTER])
    if (lead + body).find(_HEADER) != len(lead):
        lead = ""
    armoured = f"{lead}{body}\n{text[40:80]}"
    header_start = len(lead)
    starts_line = header_start == 0 or armoured[header_start - 1] == "\n"
    has_later_signature = any(
        line.startswith(_SIGNATURE_HEADERS)
        for line in armoured[header_start + len(_HEADER) :].split("\n")
    )
    if not key or flags & FLAG_TRUNCATE_KEY or not starts_line or has_later_signature:
        return armoured, None
    digest = base64.b64encode(hashlib.sha256(key).digest()).decode("ascii")
    return armoured, "SHA256:" + digest.rstrip("=")


def check_planted_fingerprint(expected: str | None, fingerprint: str | None) -> None:
    """The fingerprint is exactly the one computed for the planted key."""
    assert fingerprint == expected, f"{fingerprint!r} != {expected!r}"


def parse_location(location: str) -> LocationResult:
    """Call parse_tag_location, keeping its documented error as a value."""
    try:
        return _OPS.parse_tag_location(location)
    except TagLocationError as error:
        return error


def check_location(location: str, result: LocationResult) -> None:
    """An accepted location splits into in-set parts that rebuild it."""
    if isinstance(result, TagLocationError):
        return
    owner, repo, tag = result
    assert owner and set(owner) <= _OWNER_CHARS, f"owner {owner!r}"
    assert repo and set(repo) <= _REPO_CHARS, f"repo {repo!r}"
    assert tag and "\n" not in tag, f"tag {tag!r}"
    trimmed = location[:-1] if location.endswith("\n") else location
    rebuilt = {
        f"{prefix}{owner}/{repo}{suffix}@{tag}"
        for prefix in _URL_PREFIXES
        for suffix in ("", ".git")
    }
    assert trimmed in rebuilt, f"{location!r} is not {owner}/{repo}@{tag}"


def plant_location(flags: int, fields: list[str]) -> tuple[str, tuple[str, str, str]]:
    """Build a well-formed location and the parts it must parse to."""
    owner = "".join(c for c in fields[0] if c in _OWNER_CHARS) or "o"
    repo = "".join(c for c in fields[1] if c in _REPO_CHARS) or "r"
    if flags & FLAG_GIT_SUFFIX:
        repo += ".git"
    tag = fields[2].replace("\n", "") or "t"
    prefix = _URL_PREFIXES[((flags & FLAG_URL_PREFIX) >> 1) % len(_URL_PREFIXES)]
    location = f"{prefix}{owner}/{repo}@{tag}"
    expected_repo = repo[:-4] if repo.endswith(".git") and len(repo) > 4 else repo
    return location, (owner, expected_repo, tag)


def check_planted_location(
    expected: tuple[str, str, str], result: LocationResult
) -> None:
    """A well-formed location parses to exactly its planted parts."""
    assert result == expected, f"{result!r} != {expected!r}"


def check_tag_object(
    tagger: tuple[str | None, str | None], date: str | None, message: str | None
) -> None:
    """The extractors return their documented types for any text."""
    name, email = tagger
    assert (name is None) == (email is None), "tagger name and email go together"
    assert name is None or isinstance(name, str)
    assert email is None or isinstance(email, str)
    assert message is None or isinstance(message, str)
    if date is not None:
        assert len(date) == 25 and date.endswith("+00:00"), f"date {date!r}"
        assert date[4] == "-" and date[7] == "-" and date[10] == "T", date


def expected_date(timestamp: str) -> str | None:
    """Compute the ISO 8601 UTC time ``timestamp`` seconds after the epoch."""
    if len(timestamp) > int_digit_limit():
        return None
    try:
        return (_EPOCH + timedelta(seconds=int(timestamp))).isoformat()
    except OverflowError:
        return None


def plant_tag_object(fields: list[str]) -> tuple[str, tuple[str, str, str | None, str]]:
    """Build a tag object and the tagger, date and message it must yield."""
    name = "".join(c for c in fields[3] if c in _NAME_CHARS).strip() or "N"
    email = "".join(c for c in fields[4] if c in _EMAIL_CHARS) or "e@x"
    timestamp = "".join(c for c in fields[5] if c.isascii() and c.isdigit()) or "0"
    message = "|".join(fields[6:])
    tag_name = "".join(c for c in fields[2] if c in _REPO_CHARS) or "v1"
    tag_object = (
        "object 0123456789abcdef0123456789abcdef01234567\n"
        "type commit\n"
        f"tag {tag_name}\n"
        f"tagger {name} <{email}> {timestamp} +0000\n"
        f"\n{message}"
    )
    return tag_object, (name, email, expected_date(timestamp), message.strip())


def check_planted_tag_object(
    expected: tuple[str, str, str | None, str],
    tagger: tuple[str | None, str | None],
    date: str | None,
    message: str | None,
) -> None:
    """A planted tag object yields exactly its planted fields."""
    assert tagger == expected[:2], f"{tagger!r} != {expected[:2]!r}"
    assert date == expected[2], f"{date!r} != {expected[2]!r}"
    assert message == expected[3], f"{message!r} != {expected[3]!r}"


def _extract(
    tag_object: str,
) -> tuple[tuple[str | None, str | None], str | None, str | None]:
    return (
        _OPS._extract_tagger_info(tag_object),
        _OPS._extract_tag_date(tag_object),
        _OPS._extract_tag_message(tag_object),
    )


def check(data: bytes) -> None:
    """Fuzz entry point: raise when a target breaks its contract."""
    flags = data[0] if data else 0
    payload = data[1:]
    text = decode(payload)

    check_fingerprint_shape(fingerprint_from_ssh_signature(text))
    armoured, fingerprint = plant_signature(flags, payload, text)
    check_planted_fingerprint(fingerprint, fingerprint_from_ssh_signature(armoured))

    check_location(text, parse_location(text))
    fields = text.split("|")
    fields += [""] * (7 - len(fields))
    location, parts = plant_location(flags, fields)
    check_planted_location(parts, parse_location(location))

    check_tag_object(*_extract(text))
    tag_object, expected = plant_tag_object(fields)
    check_planted_tag_object(expected, *_extract(tag_object))


SEEDS: tuple[bytes, ...] = (
    b"\x00torvalds|linux|v6.0|John Doe|john@example.com|1704067200|Release",
    b"\x02org|repo.name|v1.2.3-rc.1+build.456|A|a@b|0|",
    b"\x0cuser|repo|-flag|N|e@x|253402300799|msg\n\nmore",
    b"\x04o|r.git|t\n|N|e@x|253402300800|",
    b"\x00o|r|t|N|e@x|" + b"9" * 4301 + b"|",
    b"\x10o|r|t@x/y|N|e@x|1|",
    b"\x01" + bytes(range(256)),
    b"\x00https://github.com/owner/repo.git@v1\n",
    b"\x00o/r@t\r\n",
    b"\x00tagger \xff <a> 1 +0000\n\nbody",
    b"\x00x\n" + _HEADER.encode() + b"\nU1NIU0lH\n" + _FOOTER.encode(),
    b"\x00" + _HEADER.encode() + b"\n\xd9\xa2\n" + _FOOTER.encode(),
    b"\x00" + bytes(range(1, 128)) * 4,
    b"\x00lead\n",
    b"\x00lead",
)


def main() -> None:
    """Fuzz from the command line under Atheris."""
    import atheris

    run(atheris, check, SEEDS, sys.argv)


if __name__ == "__main__":
    main()
