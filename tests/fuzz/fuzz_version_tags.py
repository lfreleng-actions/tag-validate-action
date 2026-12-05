# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation

"""Fuzz harness: version tag validation.

Target: ``TagValidator.validate_version(tag, allow_prefix, strict_semver)``
and, through it, ``validate_semver`` and ``validate_calver``.

Contract, from the docstrings:

- validate_version "validates the tag as both SemVer and CalVer ... A
  tag valid under both schemes ... is typed 'both' and carries the
  SemVer components; one valid under neither is typed 'other'". It
  returns a VersionInfo and documents no exception.
- validate_semver "Validates according to SemVer 2.0.0", whose
  identifiers are ASCII alphanumerics and hyphens with no leading
  zeros in numeric ones.
- validate_calver takes "a four-digit (YYYY) or two-digit (YY) year and
  a month of 1-12"; "the third component is treated as a day when it is
  1-31 and as a micro/patch number when it is 0 or greater than 31. In
  four-component versions the third component must be a day of 1-31."
- ``allow_prefix`` is "Whether to allow a 'v' or 'V' prefix" and
  ``strict`` SemVer allows "no prefix"; in strict mode it also checks
  "PEP 440 compliance", so strict SemVer is exactly the unprefixed
  SemVer that is also a PEP 440 version.

The SemVer oracle is an independent parser of the SemVer 2.0.0 grammar;
PEP 440 is checked with the grammar's published regular expression,
packaging's VERSION_PATTERN, rather than by constructing a Version;
the oracle applies int()'s digit limit to the fields packaging
converts and to no others.
CalVer tags are planted from known parts. Numbers over int()'s digit
limit cannot be represented, so such tags must not validate.

Input layout: byte 0 holds flags, the rest is UTF-8 text with invalid
bytes mapped to lone surrogates. Flag bit 0 forbids the prefix, bit 1
sets strict SemVer, bit 2 plants a CalVer tag built from the text, and
bits 3-6 pick the planted tag's four-digit year, zero-padded month,
prefix and uppercase prefix.

Run: ``python tests/fuzz/fuzz_version_tags.py [libFuzzer options]``.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path
from typing import Any

_HERE = Path(__file__).resolve().parent
for _path in (_HERE, _HERE.parents[1] / "src"):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

from fuzz_support import (  # noqa: E402
    ascii_digits,
    decode,
    int_digit_limit,
    run,
)
from packaging.version import VERSION_PATTERN  # noqa: E402

from tag_validate.models import VersionInfo  # noqa: E402
from tag_validate.validation import TagValidator  # noqa: E402

_VALIDATOR = TagValidator()
_PEP440 = re.compile(VERSION_PATTERN, re.VERBOSE | re.IGNORECASE)
_LOCAL_SEPARATORS = re.compile(r"[._-]")
_IDENT_CHARS = frozenset(
    "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ-"
)
_ALNUM = _IDENT_CHARS - {"-"}
_COMPONENTS = (
    "major",
    "minor",
    "patch",
    "prerelease",
    "build_metadata",
    "year",
    "month",
    "day",
    "micro",
    "modifier",
)

FLAG_NO_PREFIX = 0x01
FLAG_STRICT = 0x02
FLAG_PLANT_CALVER = 0x04
FLAG_FOUR_DIGIT_YEAR = 0x08
FLAG_PADDED_MONTH = 0x10
FLAG_PREFIX = 0x20
FLAG_UPPER_PREFIX = 0x40


def parse_semver(text: str) -> tuple[str, str, str, str | None, str | None] | None:
    """Parse ``text`` per the SemVer 2.0.0 grammar, without a prefix.

    Returns the major, minor and patch digit strings, the pre-release
    and the build metadata, or None when ``text`` is not SemVer.
    """
    core, plus, build = text.partition("+")
    core, dash, pre = core.partition("-")
    parts = core.split(".")
    if len(parts) != 3 or not all(_numeric_identifier(part) for part in parts):
        return None
    if dash and not _identifiers(pre, numeric_rule=True):
        return None
    if plus and not _identifiers(build, numeric_rule=False):
        return None
    return (
        parts[0],
        parts[1],
        parts[2],
        pre if dash else None,
        build if plus else None,
    )


def _numeric_identifier(text: str) -> bool:
    return ascii_digits(text) and (text == "0" or text[0] != "0")


def _identifiers(text: str, *, numeric_rule: bool) -> bool:
    for ident in text.split("."):
        if not ident or not set(ident) <= _IDENT_CHARS:
            return False
        if numeric_rule and ascii_digits(ident) and not _numeric_identifier(ident):
            return False
    return True


def fits_pep440(text: str) -> bool:
    """Return whether packaging can build a Version from ``text``.

    packaging converts the epoch, the release numbers, the pre, post
    and dev numbers and each all-digit local segment with int(); other
    local segments stay strings. A converted field over int()'s digit
    limit fails, so ``text`` must be PEP 440 and every such field fit.
    """
    match = _PEP440.fullmatch(text)
    if match is None:
        return False
    numbers = [
        match.group(name) or ""
        for name in ("epoch", "pre_n", "post_n1", "post_n2", "dev_n")
    ]
    numbers += match.group("release").split(".")
    local = match.group("local")
    if local is not None:
        numbers += [part for part in _LOCAL_SEPARATORS.split(local) if part.isdigit()]
    limit = int_digit_limit()
    return all(len(number) <= limit for number in numbers)


def check_result(
    tag: str, allow_prefix: bool, strict: bool, result: VersionInfo
) -> None:
    """Check one validate_version result against the documented contract."""
    assert result.is_valid is True, "validate_version always returns a valid type"
    assert result.raw == tag
    prefixed = tag[:1] in ("v", "V")
    body = tag[1:] if prefixed else tag
    prefix_refused = prefixed and not allow_prefix
    kind = result.version_type

    if prefix_refused:
        assert kind == "other", f"refused prefix still typed {kind}"
    if strict and prefixed:
        assert kind in ("calver", "other"), f"strict SemVer typed {kind}"
    if kind != "other":
        assert tag.isascii(), "a typed version is ASCII"
        assert not any(char.isspace() for char in tag), "a typed version has no space"
        assert result.has_prefix is prefixed

    semver = parse_semver(body)
    limit = int_digit_limit()
    fits = semver is not None and all(len(part) <= limit for part in semver[:3])
    # Strict mode refuses the prefix and adds a PEP 440 check, which
    # fails when packaging cannot build a Version from the tag.
    strict_ok = not prefixed and fits_pep440(body)
    if semver is not None and not prefix_refused and fits and (not strict or strict_ok):
        assert kind in ("semver", "both"), f"SemVer {tag!r} typed {kind}"
    if kind in ("semver", "both"):
        _check_semver(body, semver, fits, result)
        if strict:
            assert strict_ok, f"strict SemVer {tag!r} fails packaging's Version"
    elif kind == "calver":
        _check_calver(body, result)
    else:
        assert kind == "other", f"unknown version type {kind}"
        assert result.normalized == tag
        assert result.has_prefix is prefixed
        assert all(getattr(result, name) is None for name in _COMPONENTS)
        assert result.errors == []


def _check_semver(
    body: str,
    semver: tuple[str, str, str, str | None, str | None] | None,
    fits: bool,
    result: VersionInfo,
) -> None:
    assert semver is not None, f"{body!r} is not SemVer 2.0.0"
    assert fits, "a component over the int() digit limit validated"
    major, minor, patch, pre, build = semver
    got = (result.major, result.minor, result.patch, result.prerelease)
    assert got == (int(major), int(minor), int(patch), pre)
    assert result.build_metadata == build
    assert result.normalized == body
    calver_too = len(major) in (2, 4) and 1 <= int(minor) <= 12 and build is None
    expected = "both" if calver_too else "semver"
    assert result.version_type == expected, f"typed {result.version_type}"


def _check_calver(body: str, result: VersionInfo) -> None:
    year_text, _, rest = body.partition(".")
    assert ascii_digits(year_text), "CalVer year is ASCII digits"
    assert len(year_text) in (2, 4), "CalVer year has two or four digits"
    assert result.year == int(year_text)
    month_text = rest[: len(rest) - len(rest.lstrip("0123456789"))]
    assert month_text and len(month_text) <= 2, "CalVer month is one or two digits"
    month = int(month_text)
    assert result.month == month
    assert 1 <= month <= 12
    assert result.normalized is not None
    again = _VALIDATOR.validate_calver(result.normalized, allow_prefix=True)
    assert again.is_valid, "a normalized CalVer tag validates again"
    assert again.normalized == result.normalized
    assert _calver_parts(again) == _calver_parts(result)


def _calver_parts(result: VersionInfo) -> tuple[Any, ...]:
    return (result.year, result.month, result.day, result.micro, result.modifier)


def plant_calver(flags: int, text: str) -> tuple[str, dict[str, Any] | None]:
    """Build a CalVer tag from ``text`` and the components it must parse to.

    Returns the tag and the expected components, or None for the
    components when the CalVer docstring says the tag is invalid.
    """
    fields = text.split("|")
    fields += [""] * (5 - len(fields))
    year_digits = "".join(
        char for char in fields[0] if char.isascii() and char.isdigit()
    )
    width = 4 if flags & FLAG_FOUR_DIGIT_YEAR else 2
    year_text = (year_digits + "2024")[:width]
    month_digits = "".join(c for c in fields[1][:3] if c.isascii() and c.isdigit())
    month = int(month_digits or "0") % 12 + 1
    month_text = f"{month:02d}" if flags & FLAG_PADDED_MONTH else str(month)
    third = "".join(c for c in fields[2] if c.isascii() and c.isdigit())
    fourth = (
        "".join(c for c in fields[3] if c.isascii() and c.isdigit()) if third else ""
    )
    modifier = "".join(c for c in fields[4] if c in _ALNUM)

    prefix = ""
    if flags & FLAG_PREFIX:
        prefix = "V" if flags & FLAG_UPPER_PREFIX else "v"
    tag = f"{prefix}{year_text}.{month_text}"
    tag += f".{third}" if third else ""
    tag += f".{fourth}" if fourth else ""
    tag += f"-{modifier}" if modifier else ""

    limit = int_digit_limit()
    if (prefix and flags & FLAG_NO_PREFIX) or len(third) > limit or len(fourth) > limit:
        return tag, None
    expected: dict[str, Any] = {
        "year": int(year_text),
        "month": month,
        "day": None,
        "micro": None,
        "modifier": modifier or None,
    }
    if fourth:
        if not 1 <= int(third) <= 31:
            return tag, None
        expected["day"], expected["micro"] = int(third), int(fourth)
    elif third:
        key = "day" if 1 <= int(third) <= 31 else "micro"
        expected[key] = int(third)
    return tag, expected


def check_planted_calver(
    tag: str, expected: dict[str, Any] | None, result: VersionInfo
) -> None:
    """Check a planted CalVer tag parsed to exactly its planted parts."""
    if expected is None:
        assert result.version_type not in ("calver", "both"), "invalid CalVer typed"
        return
    assert result.version_type in ("calver", "both"), f"CalVer {tag!r} not typed"
    if result.version_type == "calver":
        got = {name: getattr(result, name) for name in expected}
        assert got == expected, f"{got} != {expected}"


def check(data: bytes) -> None:
    """Fuzz entry point: raise when validate_version breaks its contract."""
    flags = data[0] if data else 0
    text = decode(data[1:])
    allow_prefix = not flags & FLAG_NO_PREFIX
    strict = bool(flags & FLAG_STRICT)
    if flags & FLAG_PLANT_CALVER:
        tag, expected = plant_calver(flags, text)
        result = _VALIDATOR.validate_version(tag, allow_prefix, strict)
        check_planted_calver(tag, expected, result)
    else:
        tag = text
        result = _VALIDATOR.validate_version(tag, allow_prefix, strict)
    check_result(tag, allow_prefix, strict, result)


SEEDS: tuple[bytes, ...] = (
    b"\x001.2.3",
    b"\x00v1.2.3-rc.1+build.5",
    b"\x01v1.2.3",
    b"\x02V1.2.3",
    b"\x021.2.3",
    b"\x0224.4.1-rc.1",
    b"\x0224.4.1",
    b"\x021.2.3-foo",
    b"\x021.2.3-rc1+local.7",
    b"\x021.2.3-" + b"9" * 4301,
    b"\x021.2.3+" + b"9" * 4301,
    b"\x021.2.3+x" + b"9" * 4301,
    b"\x021.2.3+x." + b"9" * 4301,
    b"\x002025.1.15",
    b"\x002024.01.15",
    b"\x002025.02.3_post1",
    b"\x0005.04",
    b"\x001.2.3\n",
    b"\x001\xd9\xa2.0.0",
    b"\x00\xd9\xa2\xd9\xa0\xd9\xa2\xd9\xa4.1",
    b"\x001.2.3-0a.01",
    b"\x0001.2.3",
    b"\x00release-2024-q1",
    b"\x00\xff\xfe1.2.3",
    b"\x00" + b"1" * 4300 + b".0.0",
    b"\x00" + b"1" * 4301 + b".0.0",
    b"\x002024.1." + b"9" * 4301,
    b"\x0c2025|02|15|1|rc1",
    b"\x2c2024|1|40|3|",
    b"\x2c0242|3|3|",
    b"\x1c99|12|0||beta",
    b"\x6d2025|3|7||",
)


def main() -> None:
    """Fuzz from the command line under Atheris."""
    import atheris

    run(atheris, check, SEEDS, sys.argv)


if __name__ == "__main__":
    main()
