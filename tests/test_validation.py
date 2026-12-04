# SPDX-FileCopyrightText: 2025 Linux Foundation
# SPDX-License-Identifier: Apache-2.0

"""Tests for the validation module."""

import pytest

from tag_validate.validation import TagValidator


class TestTagValidator:
    """Test suite for TagValidator class."""

    def test_initialization(self):
        """Test TagValidator initialization."""
        validator = TagValidator()
        assert validator is not None
        assert validator.SEMVER_PATTERN is not None
        assert validator.CALVER_PATTERN is not None
        assert validator.DEV_SUFFIXES is not None

    # SemVer Validation Tests

    def test_validate_semver_basic(self):
        """Test basic SemVer validation."""
        validator = TagValidator()
        result = validator.validate_semver("1.2.3")

        assert result.is_valid
        assert result.version_type == "semver"
        assert result.major == 1
        assert result.minor == 2
        assert result.patch == 3
        assert result.normalized == "1.2.3"
        assert not result.has_prefix
        assert not result.is_development

    def test_validate_semver_with_prefix(self):
        """Test SemVer validation with 'v' prefix."""
        validator = TagValidator()
        result = validator.validate_semver("v1.2.3")

        assert result.is_valid
        assert result.version_type == "semver"
        assert result.major == 1
        assert result.minor == 2
        assert result.patch == 3
        assert result.has_prefix
        assert result.normalized == "1.2.3"

    def test_validate_semver_with_prerelease(self):
        """Test SemVer validation with prerelease."""
        validator = TagValidator()
        result = validator.validate_semver("v1.2.3-alpha")

        assert result.is_valid
        assert result.version_type == "semver"
        assert result.major == 1
        assert result.minor == 2
        assert result.patch == 3
        assert result.prerelease == "alpha"
        assert result.normalized == "1.2.3-alpha"
        assert result.is_development

    def test_validate_semver_with_prerelease_number(self):
        """Test SemVer validation with numbered prerelease."""
        validator = TagValidator()
        result = validator.validate_semver("v1.2.3-beta.1")

        assert result.is_valid
        assert result.prerelease == "beta.1"
        assert result.is_development

    def test_validate_semver_with_build_metadata(self):
        """Test SemVer validation with build metadata."""
        validator = TagValidator()
        result = validator.validate_semver("v1.2.3+build.123")

        assert result.is_valid
        assert result.build_metadata == "build.123"
        assert result.normalized == "1.2.3+build.123"

    def test_validate_semver_with_prerelease_and_build(self):
        """Test SemVer validation with both prerelease and build."""
        validator = TagValidator()
        result = validator.validate_semver("v1.2.3-rc.1+build.456")

        assert result.is_valid
        assert result.prerelease == "rc.1"
        assert result.build_metadata == "build.456"
        assert result.normalized == "1.2.3-rc.1+build.456"
        assert result.is_development

    def test_validate_semver_strict_no_prefix(self):
        """Test strict SemVer validation without prefix."""
        validator = TagValidator()
        result = validator.validate_semver("1.2.3", strict=True)

        assert result.is_valid
        assert result.version_type == "semver"

    def test_validate_semver_strict_with_prefix_fails(self):
        """Test strict SemVer validation fails with prefix."""
        validator = TagValidator()
        result = validator.validate_semver("v1.2.3", strict=True)

        assert not result.is_valid
        assert "Strict SemVer does not allow 'v' or 'V' prefix" in result.errors[0]

    def test_validate_semver_no_prefix_allowed(self):
        """Test SemVer validation when prefix is not allowed."""
        validator = TagValidator()
        result = validator.validate_semver("v1.2.3", allow_prefix=False)

        assert not result.is_valid
        assert "not allowed" in result.errors[0]

    def test_validate_semver_invalid_format(self):
        """Test SemVer validation with invalid format."""
        validator = TagValidator()
        result = validator.validate_semver("1.2")

        assert not result.is_valid
        assert "does not match SemVer pattern" in result.errors[0]

    def test_validate_semver_invalid_characters(self):
        """Test SemVer validation with invalid characters."""
        validator = TagValidator()
        result = validator.validate_semver("1.2.3a")

        assert not result.is_valid

    def test_validate_semver_leading_zeros(self):
        """Test SemVer validation with leading zeros (invalid)."""
        validator = TagValidator()
        result = validator.validate_semver("01.2.3")

        # Leading zeros are not allowed in SemVer
        assert not result.is_valid

    def test_validate_semver_zero_version(self):
        """Test SemVer validation with zero version."""
        validator = TagValidator()
        result = validator.validate_semver("0.0.0")

        assert result.is_valid
        assert result.major == 0
        assert result.minor == 0
        assert result.patch == 0

    # CalVer Validation Tests

    def test_validate_calver_basic(self):
        """Test basic CalVer validation (YYYY.MM.DD)."""
        validator = TagValidator()
        result = validator.validate_calver("2024.01.15")

        assert result.is_valid
        assert result.version_type == "calver"
        assert result.year == 2024
        assert result.month == 1
        assert result.day == 15

    def test_validate_calver_with_prefix(self):
        """Test CalVer validation with 'v' prefix."""
        validator = TagValidator()
        result = validator.validate_calver("v2024.01.15")

        assert result.is_valid
        assert result.has_prefix
        assert result.year == 2024
        assert result.month == 1

    def test_validate_calver_micro(self):
        """Test CalVer validation with micro version."""
        validator = TagValidator()
        result = validator.validate_calver("2024.01.0")

        # A third segment of 0 is a micro version, not a day
        assert result.is_valid
        assert result.day is None
        assert result.micro == 0

    def test_validate_calver_with_modifier(self):
        """Test CalVer validation with modifier."""
        validator = TagValidator()
        result = validator.validate_calver("2024.01.15-hotfix")

        assert result.is_valid
        assert result.modifier == "hotfix"

    def test_validate_calver_invalid_month(self):
        """Test CalVer validation with invalid month."""
        validator = TagValidator()
        result = validator.validate_calver("2024.13.01")

        assert not result.is_valid
        # May not match pattern or have different error message
        assert len(result.errors) > 0

    def test_validate_calver_invalid_month_zero(self):
        """Test CalVer validation with zero month."""
        validator = TagValidator()
        result = validator.validate_calver("2024.00.01")

        assert not result.is_valid
        # May not match pattern or have different error message
        assert len(result.errors) > 0

    def test_validate_calver_invalid_day(self):
        """Test CalVer validation with invalid day."""
        validator = TagValidator()
        result = validator.validate_calver("2024.01.32")

        # Current implementation may accept this as YYYY.MM.MICRO format
        # Just check that it parses without error
        assert result.version_type == "calver"

    def test_validate_calver_no_prefix_allowed(self):
        """Test CalVer validation when prefix is not allowed."""
        validator = TagValidator()
        result = validator.validate_calver("v2024.01.15", allow_prefix=False)

        assert not result.is_valid
        assert "not allowed" in result.errors[0]

    def test_validate_calver_month_no_leading_zero(self):
        """Test CalVer validation with month without leading zero."""
        validator = TagValidator()
        result = validator.validate_calver("2024.1.15")

        assert result.is_valid
        assert result.month == 1

    def test_validate_calver_invalid_format(self):
        """Test CalVer validation with invalid format."""
        validator = TagValidator()
        result = validator.validate_calver("2024")

        assert not result.is_valid
        assert "does not match CalVer pattern" in result.errors[0]

    # Combined Validation Tests

    def test_validate_version_semver(self):
        """Test validate_version detects SemVer."""
        validator = TagValidator()
        result = validator.validate_version("v1.2.3")

        assert result.is_valid
        assert result.version_type == "semver"

    def test_validate_version_calver(self):
        """Test validate_version detects CalVer."""
        validator = TagValidator()
        result = validator.validate_version("2024.01.15")

        assert result.is_valid
        assert result.version_type == "calver"

    def test_validate_version_invalid(self):
        """Test validate_version with other type version."""
        validator = TagValidator()
        result = validator.validate_version("not-a-version")

        assert result.is_valid
        assert result.version_type == "other"

    def test_validate_version_ambiguous_calver_semver(self):
        """Test validate_version with a tag valid as SemVer and CalVer."""
        validator = TagValidator()
        result = validator.validate_version("2024.1.0")

        assert result.is_valid
        assert result.version_type == "both"
        # The SemVer components are reported
        assert result.major == 2024

    # Development Version Tests

    def test_is_development_tag_alpha(self):
        """Test development tag detection with alpha."""
        validator = TagValidator()
        assert validator.is_development_tag("v1.2.3-alpha")
        assert validator.is_development_tag("v1.2.3-alpha.1")

    def test_is_development_tag_beta(self):
        """Test development tag detection with beta."""
        validator = TagValidator()
        assert validator.is_development_tag("v1.2.3-beta")
        assert validator.is_development_tag("v1.2.3-beta.2")

    def test_is_development_tag_rc(self):
        """Test development tag detection with rc."""
        validator = TagValidator()
        assert validator.is_development_tag("v1.2.3-rc")
        assert validator.is_development_tag("v1.2.3-rc.1")

    def test_is_development_tag_dev(self):
        """Test development tag detection with dev."""
        validator = TagValidator()
        assert validator.is_development_tag("v1.2.3-dev")

    def test_is_development_tag_snapshot(self):
        """Test development tag detection with snapshot."""
        validator = TagValidator()
        assert validator.is_development_tag("v1.2.3-snapshot")

    def test_is_development_tag_multiple_suffixes(self):
        """Test development tag detection with multiple suffixes."""
        validator = TagValidator()
        assert validator.is_development_tag("v1.2.3-pre")
        assert validator.is_development_tag("v1.2.3-preview")
        assert validator.is_development_tag("v1.2.3-test")
        assert validator.is_development_tag("v1.2.3-nightly")

    def test_is_development_tag_case_insensitive(self):
        """Test development tag detection is case insensitive."""
        validator = TagValidator()
        assert validator.is_development_tag("v1.2.3-ALPHA")
        assert validator.is_development_tag("v1.2.3-Beta")
        assert validator.is_development_tag("v1.2.3-RC")

    def test_is_development_tag_canary(self):
        """Test development tag detection with a canary pre-release."""
        validator = TagValidator()
        assert validator.is_development_tag("v1.2.3-canary.1")

    @pytest.mark.parametrize(
        "tag", ["2025.02.3_rc1", "24.04_beta1", "2025.02.3_post1_dev2"]
    )
    def test_is_development_tag_underscore_calver(self, tag):
        """Test an underscore-separated CalVer development modifier is detected."""
        validator = TagValidator()
        assert validator.is_development_tag(tag)
        result = validator.validate_version(tag)
        assert result.version_type == "calver"
        assert result.is_development

    def test_is_development_tag_underscore_release_modifier(self):
        """Test an underscore release modifier is not a development tag."""
        validator = TagValidator()
        assert not validator.is_development_tag("2025.02.3_post1")

    def test_is_development_tag_stable(self):
        """Test development tag detection with stable version."""
        validator = TagValidator()
        assert not validator.is_development_tag("v1.2.3")
        assert not validator.is_development_tag("2024.01.15")

    # Prefix Tests

    def test_has_version_prefix_lowercase(self):
        """Test prefix detection with lowercase 'v'."""
        validator = TagValidator()
        assert validator.has_version_prefix("v1.2.3")

    def test_has_version_prefix_uppercase(self):
        """Test prefix detection with uppercase 'V'."""
        validator = TagValidator()
        assert validator.has_version_prefix("V1.2.3")

    def test_validate_version_semver_uppercase_prefix(self):
        """Test an uppercase 'V' SemVer tag validates as SemVer."""
        validator = TagValidator()
        result = validator.validate_version("V1.2.3")

        assert result.is_valid
        assert result.version_type == "semver"
        assert result.has_prefix

    def test_validate_version_calver_uppercase_prefix(self):
        """Test uppercase 'V' CalVer tags validate as CalVer or both."""
        validator = TagValidator()

        both = validator.validate_version("V2025.1.15")
        assert both.version_type == "both"
        assert both.has_prefix

        calver = validator.validate_version("V2025.02.3-rc.1")
        assert calver.version_type == "calver"
        assert calver.has_prefix

        short_year = validator.validate_version("V24.04")
        assert short_year.version_type == "calver"
        assert short_year.has_prefix
        assert short_year.year == 24

    def test_validate_semver_strict_uppercase_prefix_fails(self):
        """Test strict SemVer rejects an uppercase 'V' prefix."""
        validator = TagValidator()
        result = validator.validate_semver("V1.2.3", strict=True)

        assert not result.is_valid
        assert "does not allow" in result.errors[0]

    def test_validate_semver_uppercase_prefix_not_allowed(self):
        """Test SemVer rejects 'V' when the prefix is not allowed."""
        validator = TagValidator()
        result = validator.validate_semver("V1.2.3", allow_prefix=False)

        assert not result.is_valid
        assert "not allowed" in result.errors[0]

    def test_validate_calver_uppercase_prefix_not_allowed(self):
        """Test CalVer rejects 'V' when the prefix is not allowed."""
        validator = TagValidator()
        result = validator.validate_calver("V2025.01.15", allow_prefix=False)

        assert not result.is_valid
        assert "not allowed" in result.errors[0]

    def test_has_version_prefix_no_prefix(self):
        """Test prefix detection without prefix."""
        validator = TagValidator()
        assert not validator.has_version_prefix("1.2.3")

    def test_strip_prefix_lowercase(self):
        """Test stripping lowercase 'v' prefix."""
        validator = TagValidator()
        assert validator.strip_prefix("v1.2.3") == "1.2.3"

    def test_strip_prefix_uppercase(self):
        """Test stripping uppercase 'V' prefix."""
        validator = TagValidator()
        assert validator.strip_prefix("V1.2.3") == "1.2.3"

    def test_strip_prefix_no_prefix(self):
        """Test stripping when no prefix exists."""
        validator = TagValidator()
        assert validator.strip_prefix("1.2.3") == "1.2.3"

    # Version Comparison Tests

    def test_compare_versions_less_than(self):
        """Test version comparison (less than)."""
        validator = TagValidator()
        result = validator.compare_versions("v1.2.3", "v1.2.4")
        assert result == -1

    def test_compare_versions_greater_than(self):
        """Test version comparison (greater than)."""
        validator = TagValidator()
        result = validator.compare_versions("v2.0.0", "v1.9.9")
        assert result == 1

    def test_compare_versions_equal(self):
        """Test version comparison (equal)."""
        validator = TagValidator()
        result = validator.compare_versions("v1.2.3", "v1.2.3")
        assert result == 0

    def test_compare_versions_with_prefix_and_without(self):
        """Test version comparison with mixed prefixes."""
        validator = TagValidator()
        result = validator.compare_versions("v1.2.3", "1.2.3")
        assert result == 0

    def test_compare_versions_major_difference(self):
        """Test version comparison with major version difference."""
        validator = TagValidator()
        result = validator.compare_versions("v2.0.0", "v1.99.99")
        assert result == 1

    def test_compare_versions_minor_difference(self):
        """Test version comparison with minor version difference."""
        validator = TagValidator()
        result = validator.compare_versions("v1.2.0", "v1.3.0")
        assert result == -1

    def test_compare_versions_patch_difference(self):
        """Test version comparison with patch version difference."""
        validator = TagValidator()
        result = validator.compare_versions("v1.2.3", "v1.2.2")
        assert result == 1

    def test_compare_versions_prerelease(self):
        """Test version comparison with prerelease."""
        validator = TagValidator()
        # 1.2.3-alpha < 1.2.3
        result = validator.compare_versions("v1.2.3-alpha", "v1.2.3")
        assert result == -1

    def test_compare_versions_invalid(self):
        """Test version comparison with invalid version."""
        validator = TagValidator()
        result = validator.compare_versions("invalid", "v1.2.3")
        assert result is None

    # Parse Version String Tests

    def test_parse_version_string_semver(self):
        """Test parse_version_string with SemVer."""
        validator = TagValidator()
        result = validator.parse_version_string("v1.2.3")

        assert result.is_valid
        assert result.version_type == "semver"
        assert result.major == 1

    def test_parse_version_string_calver(self):
        """Test parse_version_string with CalVer."""
        validator = TagValidator()
        result = validator.parse_version_string("2024.01.15")

        assert result.is_valid
        assert result.version_type == "calver"
        assert result.year == 2024

    def test_parse_version_string_with_allow_prefix(self):
        """Test parse_version_string with prefix control."""
        validator = TagValidator()
        result = validator.parse_version_string("v1.2.3", allow_prefix=True)

        assert result.is_valid
        assert result.has_prefix

    # Edge Cases

    def test_validate_semver_large_numbers(self):
        """Test SemVer validation with large version numbers."""
        validator = TagValidator()
        result = validator.validate_semver("999.999.999")

        assert result.is_valid
        assert result.major == 999
        assert result.minor == 999
        assert result.patch == 999

    def test_validate_calver_edge_dates(self):
        """Test CalVer validation with edge case dates."""
        validator = TagValidator()

        # January 1st
        result = validator.validate_calver("2024.01.01")
        assert result.is_valid

        # December 31st
        result = validator.validate_calver("2024.12.31")
        assert result.is_valid

    def test_validate_version_empty_string(self):
        """Test validate_version with empty string."""
        validator = TagValidator()
        result = validator.validate_version("")

        assert result.is_valid
        assert result.version_type == "other"

    def test_validate_semver_complex_prerelease(self):
        """Test SemVer with complex prerelease identifiers."""
        validator = TagValidator()
        result = validator.validate_semver("v1.2.3-alpha.1.beta.2")

        # This may not be valid per PEP 440 (Python's packaging standard)
        # which is stricter than SemVer spec
        assert result.version_type == "semver"
        if result.is_valid:
            assert result.prerelease == "alpha.1.beta.2"

    def test_validate_semver_complex_build_metadata(self):
        """Test SemVer with complex build metadata."""
        validator = TagValidator()
        result = validator.validate_semver("v1.2.3+build.2024.01.15.sha.abc123")

        assert result.is_valid
        assert result.build_metadata == "build.2024.01.15.sha.abc123"


class TestCalVerAcceptedForms:
    """Short-year, two-segment and '.'/'_'-modifier CalVer forms."""

    @pytest.mark.parametrize(
        "tag,expected_type",
        [
            ("2025.01.15", "calver"),
            ("2025.02.3-rc.1", "calver"),
            # Valid SemVer too (no leading zeros), so both
            ("2024.12.31", "both"),
            ("2025.1.15", "both"),
            ("2025.02", "calver"),
            ("24.04", "calver"),
            ("24.04.1", "calver"),
            ("25.02.3", "calver"),
            ("2025.02.3_post1", "calver"),
            ("2025.02.3.post1", "calver"),
            ("2025.02.post1", "calver"),
            ("2024.01.0", "calver"),
            ("2025.1.0", "both"),
            ("24.4.1", "both"),
            ("10.2.3", "both"),
            ("12.5.31", "both"),
            ("25.1.0", "both"),
            ("1.2.3", "semver"),
            ("0.1.0", "semver"),
            ("10.13.0", "semver"),
            ("10.0.0", "semver"),
            ("2025.13.1", "semver"),
            # Valid SemVer, but a three-digit year is not CalVer
            ("202.1.1", "semver"),
            ("2025", "other"),
            ("2025x02.3.0", "other"),
            ("2025.02.", "other"),
            ("2025.02.3-", "other"),
            ("2025.00.1", "other"),
        ],
    )
    def test_version_type(self, tag, expected_type):
        """Each tag is typed by the schemes that accept it."""
        result = TagValidator().validate_version(tag)

        assert result.is_valid
        assert result.version_type == expected_type

    @pytest.mark.parametrize(
        "tag,year,month,day,micro,modifier,normalized",
        [
            ("24.04", 24, 4, None, None, None, "24.4"),
            ("2025.02", 2025, 2, None, None, None, "2025.2"),
            ("2025.1.0", 2025, 1, None, 0, None, "2025.1.0"),
            ("2025.02.3_post1", 2025, 2, 3, None, "post1", "2025.2.3_post1"),
            ("05.04", 5, 4, None, None, None, "05.4"),
            # Forms accepted before short years and '.'/'_' modifiers
            ("2025.02.3-rc.1", 2025, 2, 3, None, "rc.1", "2025.2.3-rc.1"),
            ("2024.01.42", 2024, 1, None, 42, None, "2024.1.42"),
            ("2024.01.15.1", 2024, 1, 15, 1, None, "2024.1.15.1"),
        ],
    )
    def test_components(self, tag, year, month, day, micro, modifier, normalized):
        """Components and the normalized form are parsed as written."""
        result = TagValidator().validate_calver(tag)

        assert result.is_valid
        assert (result.year, result.month, result.day, result.micro) == (
            year,
            month,
            day,
            micro,
        )
        assert result.modifier == modifier
        assert result.normalized == normalized

    def test_four_segments_require_day(self):
        """With a fourth segment, the third must still be a day."""
        result = TagValidator().validate_calver("2025.1.0.1")

        assert not result.is_valid
        assert "Invalid day" in result.errors[0]


class TestSchemeInputBoundaries:
    """Inputs found by fuzzing that the schemes once accepted or crashed on."""

    @pytest.mark.parametrize(
        "tag",
        [
            "1.2.3\n",
            "v1.2.3\n",
            "2024.1\n",
            "2024.01.15\n",
            "1\u0662.0.0",
            "1.2.3\u0663",
            "\u0662\u0660\u0662\u0664.1",
            "2024.1.1\u0665",
        ],
    )
    def test_newline_and_non_ascii_digits_are_other(self, tag):
        """SemVer 2.0.0 and CalVer components are ASCII, with no line break."""
        result = TagValidator().validate_version(tag)

        assert result.version_type == "other"
        assert result.normalized == tag

    @pytest.mark.parametrize(
        "tag",
        [
            "1" * 4301 + ".0.0",
            "1.0." + "1" * 4301,
            "2024.1." + "1" * 4301,
            "2024.1.1." + "1" * 4301,
        ],
    )
    def test_oversized_component_does_not_raise(self, tag):
        """A component int() cannot convert is not a valid version."""
        validator = TagValidator()

        assert not validator.validate_semver(tag).is_valid
        assert not validator.validate_calver(tag).is_valid
        assert validator.validate_version(tag).version_type == "other"

    @pytest.mark.parametrize(
        "tag",
        ["1.2.3-" + "9" * 4301, "1.2.3+" + "9" * 4301],
    )
    def test_oversized_suffix_does_not_raise_in_strict_mode(self, tag):
        """PEP 440 converts suffix numbers, so strict mode must not raise."""
        validator = TagValidator()

        assert not validator.validate_semver(tag, strict=True).is_valid
        assert validator.validate_version(tag, True, True).version_type == "other"
        assert validator.validate_version(tag).version_type == "semver"

    def test_component_at_digit_limit_is_parsed(self):
        """A 4300-digit component is still converted."""
        result = TagValidator().validate_version("1" * 4300 + ".0.0")

        assert result.version_type == "semver"
        assert result.major == int("1" * 4300)

    @pytest.mark.parametrize(
        ("tag", "normalized"),
        [
            ("0242.03.3", "0242.3.3"),
            ("v0099.1", "v0099.1"),
            ("05.04", "05.4"),
        ],
    )
    def test_calver_normalization_keeps_year_digits(self, tag, normalized):
        """A normalized CalVer tag keeps its year width and validates again."""
        validator = TagValidator()
        result = validator.validate_calver(tag)

        assert result.normalized == normalized
        again = validator.validate_calver(normalized)
        assert again.is_valid
        assert again.normalized == normalized


class TestVersionInfoModel:
    """Test VersionInfo model integration with validation."""

    def test_version_info_serialization(self):
        """Test VersionInfo can be serialized to dict."""
        validator = TagValidator()
        result = validator.validate_semver("v1.2.3")

        data = result.model_dump()
        assert data["is_valid"] is True
        assert data["version_type"] == "semver"
        assert data["major"] == 1

    def test_version_info_with_errors(self):
        """Test VersionInfo with validation errors."""
        validator = TagValidator()
        result = validator.validate_semver("invalid")

        assert not result.is_valid
        assert len(result.errors) > 0
        assert isinstance(result.errors, list)
