# SPDX-FileCopyrightText: 2026 Linux Foundation
# SPDX-License-Identifier: Apache-2.0

"""SemVer and CalVer validation for tag-validate.

Holds the two versioning-scheme validators together with the regular
expressions that drive them. :class:`~tag_validate.validation.TagValidator`
inherits from :class:`VersionSchemeMixin`, so the schemes stay reachable
as ``TagValidator.validate_semver`` / ``TagValidator.validate_calver``.
"""

import logging
import re
from typing import Literal

from packaging.version import InvalidVersion, Version

from .models import VersionInfo

# Bound to the public module's name so log records keep reporting
# `tag_validate.validation` no matter which sibling module emits them.
logger = logging.getLogger(f"{__package__}.validation")


def _component_too_large(
    tag: str, version_type: Literal["semver", "calver"]
) -> VersionInfo:
    """Reject a tag whose numeric component exceeds int()'s digit limit."""
    return VersionInfo(
        raw=tag,
        is_valid=False,
        version_type=version_type,
        errors=["Numeric version component has too many digits"],
    )


class VersionSchemeMixin:
    """Version-scheme validators shared by :class:`TagValidator`.

    Attributes:
        SEMVER_PATTERN: Regex pattern for Semantic Versioning
        CALVER_PATTERN: Regex pattern for Calendar Versioning
        DEV_SUFFIXES: List of development version indicators
    """

    # Development version suffixes
    DEV_SUFFIXES = [
        "alpha",
        "beta",
        "rc",
        "dev",
        "snapshot",
        "pre",
        "preview",
        "test",
        "nightly",
        "canary",
    ]

    # SemVer pattern: [vV]?MAJOR.MINOR.PATCH[-PRERELEASE][+BUILD]
    # SemVer 2.0.0 digits are ASCII only, hence re.ASCII; \Z rather than
    # $ so a trailing newline does not match.
    SEMVER_PATTERN = re.compile(
        r"^[vV]?"  # Optional 'v' or 'V' prefix
        r"(?P<major>0|[1-9]\d*)"  # Major version
        r"\."
        r"(?P<minor>0|[1-9]\d*)"  # Minor version
        r"\."
        r"(?P<patch>0|[1-9]\d*)"  # Patch version
        r"(?:-(?P<prerelease>(?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*)"
        r"(?:\.(?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*))*))?"  # Pre-release
        r"(?:\+(?P<build>[0-9a-zA-Z-]+(?:\.[0-9a-zA-Z-]+)*))?"  # Build metadata
        r"\Z",
        re.VERBOSE | re.ASCII,
    )

    # CalVer pattern: [vV]?YYYY.MM or YY.MM, optionally followed by one
    # or two numeric segments and a modifier
    CALVER_PATTERN = re.compile(
        r"^[vV]?"  # Optional 'v' or 'V' prefix
        r"(?P<year>\d{4}|\d{2})"  # Year (4 or 2 digits)
        r"\."
        r"(?P<month>0?[1-9]|1[0-2])"  # Month (1-12, optional leading zero)
        r"(?:\.(?P<day_or_micro>\d+)"  # Optional day (1-31) or micro version
        r"(?:\.(?P<micro>\d+))?)?"  # Optional micro after a day
        r"(?:(?P<dash_sep>-)(?P<dash_modifier>[a-zA-Z0-9._-]+)"  # -modifier
        r"|(?P<sep>[._])"  # or .modifier / _modifier
        r"(?P<modifier>[0-9A-Za-z]+(?:[._-][0-9A-Za-z]+)*))?"
        r"\Z",
        re.ASCII,
    )

    def validate_semver(
        self,
        tag: str,
        allow_prefix: bool = True,
        strict: bool = False,
    ) -> VersionInfo:
        """Validate a Semantic Version string.

        Validates according to SemVer 2.0.0 specification:
        https://semver.org/spec/v2.0.0.html

        Args:
            tag: Version string to validate
            allow_prefix: Whether to allow a 'v' or 'V' prefix
            strict: Whether to enforce strict SemVer (no prefix, exact format)

        Returns:
            VersionInfo: Validation result with parsed components

        Examples:
            >>> validator = TagValidator()
            >>> result = validator.validate_semver("1.2.3")
            >>> result.major, result.minor, result.patch
            (1, 2, 3)
        """
        logger.debug(f"Validating as SemVer: {tag}")

        # Check for prefix
        has_prefix = tag[:1] in ("v", "V")
        if has_prefix and not allow_prefix:
            return VersionInfo(
                raw=tag,
                is_valid=False,
                version_type="semver",
                errors=["Version prefix 'v' or 'V' not allowed in strict mode"],
            )

        if strict and has_prefix:
            return VersionInfo(
                raw=tag,
                is_valid=False,
                version_type="semver",
                errors=["Strict SemVer does not allow 'v' or 'V' prefix"],
            )

        # Match against SemVer pattern
        match = self.SEMVER_PATTERN.match(tag)
        if not match:
            return VersionInfo(
                raw=tag,
                is_valid=False,
                version_type="semver",
                errors=["String does not match SemVer pattern (MAJOR.MINOR.PATCH)"],
            )

        # Extract components
        groups = match.groupdict()
        try:
            major = int(groups["major"])
            minor = int(groups["minor"])
            patch = int(groups["patch"])
        except ValueError:
            return _component_too_large(tag, "semver")
        prerelease = groups.get("prerelease")
        build_metadata = groups.get("build")

        # Build normalized version string (without prefix)
        version_str = f"{major}.{minor}.{patch}"
        if prerelease:
            version_str += f"-{prerelease}"
        if build_metadata:
            version_str += f"+{build_metadata}"

        # Validate with packaging library (only in strict mode)
        # SemVer 2.0.0 allows hyphens in prerelease identifiers, but PEP 440 doesn't
        # So we only enforce PEP 440 compliance in strict mode
        if strict:
            try:
                Version(version_str)
            except InvalidVersion as e:
                return VersionInfo(
                    raw=tag,
                    is_valid=False,
                    version_type="semver",
                    errors=[f"Invalid version per PEP 440: {e}"],
                )
            except ValueError:
                return _component_too_large(tag, "semver")

        # Check if development version
        is_dev = self.is_development_tag(tag)

        # Build result
        result = VersionInfo(
            raw=tag,
            normalized=version_str,
            is_valid=True,
            version_type="semver",
            has_prefix=has_prefix,
            major=major,
            minor=minor,
            patch=patch,
            prerelease=prerelease,
            build_metadata=build_metadata,
            is_development=is_dev,
        )

        logger.debug(f"SemVer validation successful: {result.normalized}")
        return result

    def validate_calver(
        self,
        tag: str,
        allow_prefix: bool = True,
    ) -> VersionInfo:
        """Validate a Calendar Version string.

        Supports common CalVer patterns, with a four-digit (YYYY) or
        two-digit (YY) year and a month of 1-12:
        - YYYY.MM (e.g., 2025.02, 24.04)
        - YYYY.MM.DD (e.g., 2024.01.15)
        - YYYY.MM.MICRO (e.g., 2024.01.42, 2025.1.0)
        - YYYY.MM.DD.MICRO (e.g., 2024.01.15.1)

        Any of these may end in a modifier introduced by '-', '.' or
        '_' (e.g., 2025.02.3-rc.1, 2025.02.3.post1, 2025.02.3_post1).

        In three-component versions the third component is treated as
        a day when it is 1-31 and as a micro/patch number when it is 0
        or greater than 31. In four-component versions the third
        component must be a day of 1-31.

        Args:
            tag: Version string to validate
            allow_prefix: Whether to allow a 'v' or 'V' prefix

        Returns:
            VersionInfo: Validation result with parsed components

        Examples:
            >>> validator = TagValidator()
            >>> result = validator.validate_calver("2024.01.15")
            >>> result.year, result.month
            (2024, 1)
        """
        logger.debug(f"Validating as CalVer: {tag}")

        # Check for prefix
        has_prefix = tag[:1] in ("v", "V")
        if has_prefix and not allow_prefix:
            return VersionInfo(
                raw=tag,
                is_valid=False,
                version_type="calver",
                errors=["Version prefix 'v' or 'V' not allowed"],
            )

        # Match against CalVer pattern
        match = self.CALVER_PATTERN.match(tag)
        if not match:
            return VersionInfo(
                raw=tag,
                is_valid=False,
                version_type="calver",
                errors=["String does not match CalVer pattern (YYYY.MM[.DD])"],
            )

        # Extract components
        groups = match.groupdict()
        year_text = groups["year"]
        year = int(year_text)
        month = int(groups["month"])
        try:
            day_or_micro = (
                int(groups["day_or_micro"])
                if groups["day_or_micro"] is not None
                else None
            )
            micro = int(groups["micro"]) if groups["micro"] is not None else None
        except ValueError:
            return _component_too_large(tag, "calver")
        if groups["dash_sep"]:
            modifier_sep, modifier = groups["dash_sep"], groups["dash_modifier"]
        else:
            modifier_sep, modifier = groups["sep"], groups["modifier"]

        # Validate month
        if not (1 <= month <= 12):
            return VersionInfo(
                raw=tag,
                is_valid=False,
                version_type="calver",
                errors=[f"Invalid month: {month} (must be 1-12)"],
            )

        # Two-digit years keep their two digits (05.04 -> 05.4)
        year_str = f"{year:02d}" if len(year_text) == 2 else str(year)

        # Validate day/micro component layout
        day: int | None = None
        if day_or_micro is None:
            # YYYY.MM format
            version_str = f"{year_str}.{month}"
        elif micro is not None:
            # Four components: YYYY.MM.DD.MICRO (DD must be a valid day)
            if not (1 <= day_or_micro <= 31):
                return VersionInfo(
                    raw=tag,
                    is_valid=False,
                    version_type="calver",
                    errors=[
                        f"Invalid day: {day_or_micro} (must be 1-31 in "
                        "YYYY.MM.DD.MICRO format)"
                    ],
                )
            day = day_or_micro
            version_str = f"{year_str}.{month}.{day}.{micro}"
        elif 1 <= day_or_micro <= 31:
            # YYYY.MM.DD format
            day = day_or_micro
            version_str = f"{year_str}.{month}.{day}"
        else:
            # YYYY.MM.MICRO format (0 or above 31)
            micro = day_or_micro
            version_str = f"{year_str}.{month}.{micro}"

        if modifier:
            version_str += f"{modifier_sep}{modifier}"

        # Check if development version
        is_dev = self.is_development_tag(tag)

        # Build result
        result = VersionInfo(
            raw=tag,
            normalized=version_str if not has_prefix else f"v{version_str}",
            is_valid=True,
            version_type="calver",
            has_prefix=has_prefix,
            year=year,
            month=month,
            day=day,
            micro=micro,
            modifier=modifier,
            is_development=is_dev,
        )

        logger.debug(f"CalVer validation successful: {result.normalized}")
        return result

    def is_development_tag(self, tag: str) -> bool:
        """Check if a version string indicates a development release.

        Development versions are identified by common suffixes like:
        alpha, beta, rc, dev, snapshot, pre, preview, test, nightly, canary

        Args:
            tag: Version string to check

        Returns:
            bool: True if tag appears to be a development version

        Examples:
            >>> validator = TagValidator()
            >>> validator.is_development_tag("v1.2.3-alpha")
            True
            >>> validator.is_development_tag("v1.2.3")
            False
        """
        tag_lower = tag.lower()
        for suffix in self.DEV_SUFFIXES:
            # Check for suffix after a separator (e.g., -alpha, .beta1, _rc1)
            if any(f"{sep}{suffix}" in tag_lower for sep in "-._"):
                logger.debug(
                    f"Tag '{tag}' identified as development version (suffix: {suffix})"
                )
                return True
        return False
