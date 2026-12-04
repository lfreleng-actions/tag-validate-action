# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation

"""Replay the fuzz harness seeds and check each oracle rejects a wrong result.

The harnesses live in tests/fuzz and need Atheris only to fuzz. Their
``check`` functions and oracles run here without it.
"""

import importlib.util
import subprocess
import sys
from pathlib import Path
from types import ModuleType

import pytest

from tag_validate.netrc import NetrcCredentials, NetrcParser
from tag_validate.tag_operations import TagLocationError

FUZZ_DIR = Path(__file__).resolve().parent / "fuzz"
HARNESSES = ("fuzz_version_tags", "fuzz_tag_objects", "fuzz_netrc")


def _load(name: str) -> ModuleType:
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, FUZZ_DIR / f"{name}.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


version = _load("fuzz_version_tags")
tag_objects = _load("fuzz_tag_objects")
netrc = _load("fuzz_netrc")
support = _load("fuzz_support")


@pytest.mark.parametrize(
    ("harness", "seed"),
    [
        pytest.param(name, seed, id=f"{name}-{index}")
        for name in HARNESSES
        for index, seed in enumerate(_load(name).SEEDS)
    ],
)
def test_seed_replays_clean(harness, seed):
    """Every literal seed passes its harness's checks."""
    _load(harness).check(seed)


def test_only_harnesses_import_atheris():
    """The literal Atheris import marks the harness files and nothing else."""
    root = FUZZ_DIR.parents[1]
    try:
        listed = subprocess.run(
            ["git", "ls-files", "--cached", "*.py"],
            cwd=root,
            capture_output=True,
            text=True,
            check=True,
        ).stdout.split()
    except (OSError, subprocess.CalledProcessError):
        pytest.skip("git is not available")
    marker = "import " + "atheris"
    found = {
        path
        for path in listed
        if (root / path).is_file()
        and marker in (root / path).read_text(encoding="utf-8")
    }
    assert found == {f"tests/fuzz/{name}.py" for name in HARNESSES}


class FakeAtheris:
    """Record what a harness asks of Atheris."""

    def __init__(self):
        self.calls = []

    def instrument_all(self):
        self.calls.append("instrument_all")

    def Setup(self, argv, test_one_input):  # noqa: N802
        self.calls.append("Setup")
        self.argv = argv

    def Fuzz(self):  # noqa: N802
        self.calls.append("Fuzz")


def test_run_fuzzes_from_seeds_without_files(tmp_path):
    """With no input file, the seeds join the corpus directories."""
    atheris = FakeAtheris()
    support.run(atheris, version.check, (b"a", b"b"), ["h", "-runs=0", str(tmp_path)])

    assert atheris.calls == ["instrument_all", "Setup", "Fuzz"]
    assert atheris.argv[:3] == ["h", "-runs=0", str(tmp_path)]
    seed_dir = Path(atheris.argv[3])
    assert sorted(p.read_bytes() for p in seed_dir.iterdir()) == [b"a", b"b"]


def test_run_replays_given_files_only(tmp_path):
    """Given an input file, the harness runs that file and adds no seeds."""
    crash = tmp_path / "crash"
    crash.write_bytes(b"x")
    atheris = FakeAtheris()
    support.run(atheris, version.check, (b"a",), ["h", str(crash)])

    assert atheris.argv == ["h", str(crash)]


class TestVersionOracles:
    """Each version-tag oracle rejects a deliberately wrong result."""

    def _result(self, tag):
        return version._VALIDATOR.validate_version(tag, True, False)

    @pytest.mark.parametrize(
        ("tag", "update"),
        [
            ("1.2.3", {"major": 2}),
            ("1.2.3-rc.1", {"prerelease": "rc.2"}),
            ("1.2.3", {"version_type": "other"}),
            ("24.4.1", {"version_type": "semver"}),
            ("2024.01.15", {"year": 2023}),
            ("2024.01.15", {"normalized": "2024.1.16"}),
            ("release", {"version_type": "semver"}),
            ("release", {"normalized": "Release"}),
            ("v1.2.3", {"has_prefix": False}),
        ],
    )
    def test_check_result_rejects(self, tag, update):
        wrong = self._result(tag).model_copy(update=update)
        with pytest.raises(AssertionError):
            version.check_result(tag, True, False, wrong)

    def test_check_result_rejects_typed_refused_prefix(self):
        wrong = self._result("v1.2.3")
        with pytest.raises(AssertionError):
            version.check_result("v1.2.3", False, False, wrong)

    def test_check_result_rejects_strict_core_typed_other(self):
        tag = "1.2.3"
        right = version._VALIDATOR.validate_version(tag, True, True)
        version.check_result(tag, True, True, right)
        wrong = version._VALIDATOR.validate_version("release", True, True)
        wrong = wrong.model_copy(update={"raw": tag, "normalized": tag})
        with pytest.raises(AssertionError):
            version.check_result(tag, True, True, wrong)

    def test_check_result_rejects_non_pep440_strict_semver(self):
        tag = "1.2.3-foo"
        right = version._VALIDATOR.validate_version(tag, True, True)
        assert right.version_type == "other"
        version.check_result(tag, True, True, right)
        wrong = self._result(tag)
        assert wrong.version_type == "semver"
        with pytest.raises(AssertionError):
            version.check_result(tag, True, True, wrong)

    def test_check_result_requires_strict_pep440_semver(self):
        tag = "1.2.3-rc1+local.7"
        right = version._VALIDATOR.validate_version(tag, True, True)
        assert right.version_type == "semver"
        version.check_result(tag, True, True, right)
        wrong = version._VALIDATOR.validate_version("release", True, True)
        wrong = wrong.model_copy(update={"raw": tag, "normalized": tag})
        with pytest.raises(AssertionError):
            version.check_result(tag, True, True, wrong)

    def test_check_result_rejects_strict_semver_packaging_cannot_convert(self):
        tag = "1.2.3+" + "9" * 4301
        right = version._VALIDATOR.validate_version(tag, True, True)
        assert right.version_type == "other"
        version.check_result(tag, True, True, right)
        wrong = self._result(tag)
        assert wrong.version_type == "semver"
        with pytest.raises(AssertionError):
            version.check_result(tag, True, True, wrong)

    def test_check_result_requires_strict_semver_with_long_local_string(self):
        tag = "1.2.3+x" + "9" * 4301
        right = version._VALIDATOR.validate_version(tag, True, True)
        assert right.version_type == "semver"
        version.check_result(tag, True, True, right)
        wrong = version._VALIDATOR.validate_version("release", True, True)
        wrong = wrong.model_copy(update={"raw": tag, "normalized": tag})
        with pytest.raises(AssertionError):
            version.check_result(tag, True, True, wrong)

    def test_check_planted_calver_rejects(self):
        flags = version.FLAG_FOUR_DIGIT_YEAR | version.FLAG_PADDED_MONTH
        tag, expected = version.plant_calver(flags, "2025|2|15")
        result = self._result(tag)
        assert result.version_type == "calver"
        version.check_planted_calver(tag, expected, result)
        with pytest.raises(AssertionError):
            version.check_planted_calver(tag, {**expected, "day": 16}, result)
        with pytest.raises(AssertionError):
            version.check_planted_calver(tag, None, result)

    def test_parse_semver_rejects_leading_zero(self):
        assert version.parse_semver("1.2.3-rc.1") == ("1", "2", "3", "rc.1", None)
        assert version.parse_semver("01.2.3") is None
        assert version.parse_semver("1.2.3-01") is None


class TestTagObjectOracles:
    """Each tag-object oracle rejects a deliberately wrong result."""

    @pytest.mark.parametrize(
        "fingerprint",
        ["SHA256:short", "MD5:" + "A" * 43, "SHA256:" + "!" * 43],
    )
    def test_check_fingerprint_shape_rejects(self, fingerprint):
        with pytest.raises(AssertionError):
            tag_objects.check_fingerprint_shape(fingerprint)

    def test_check_planted_fingerprint_rejects(self):
        armoured, expected = tag_objects.plant_signature(0, b"key-and-rest", "")
        assert expected is not None
        with pytest.raises(AssertionError):
            tag_objects.check_planted_fingerprint(expected, None)
        with pytest.raises(AssertionError):
            tag_objects.check_planted_fingerprint(expected, expected[:-1] + "A")

    @pytest.mark.parametrize(
        ("location", "result"),
        [
            ("o/r@t", ("o", "x", "t")),
            ("o/r@t", ("o", "r", "t\n")),
            ("o/r@t", ("o", "r", "u")),
            ("o!/r@t", ("o!", "r", "t")),
        ],
    )
    def test_check_location_rejects(self, location, result):
        with pytest.raises(AssertionError):
            tag_objects.check_location(location, result)

    def test_check_location_accepts_documented_error(self):
        tag_objects.check_location("bad", TagLocationError("bad"))

    def test_check_planted_location_rejects(self):
        with pytest.raises(AssertionError):
            tag_objects.check_planted_location(("o", "r", "t"), ("o", "r.git", "t"))
        with pytest.raises(AssertionError):
            tag_objects.check_planted_location(("o", "r", "t"), TagLocationError("x"))

    @pytest.mark.parametrize(
        ("tagger", "date", "message"),
        [
            (("name", None), None, None),
            ((None, None), "2024-01-01", None),
            ((None, None), None, 1),
        ],
    )
    def test_check_tag_object_rejects(self, tagger, date, message):
        with pytest.raises(AssertionError):
            tag_objects.check_tag_object(tagger, date, message)

    def test_check_planted_tag_object_rejects(self):
        tag_object, expected = tag_objects.plant_tag_object(
            ["o", "r", "v1", "N", "e@x", "60", "msg"]
        )
        got = tag_objects._extract(tag_object)
        tag_objects.check_planted_tag_object(expected, *got)
        tagger, date, message = got
        for wrong in (
            (("M", "e@x"), date, message),
            (tagger, "1970-01-01T00:00:00+00:00", message),
            (tagger, date, "other"),
        ):
            with pytest.raises(AssertionError):
                tag_objects.check_planted_tag_object(expected, *wrong)


class _LostEntryParser(NetrcParser):
    """A parser whose lookups lose every machine entry."""

    def get_credentials(self, machine):
        return self._default


class TestNetrcOracles:
    """Each netrc oracle rejects a deliberately wrong result."""

    def test_check_parser_rejects_lost_entry(self):
        content = "machine h login u password p\n"
        netrc.check_parser(NetrcParser(content))
        with pytest.raises(AssertionError):
            netrc.check_parser(_LostEntryParser(content))

    def test_check_parser_rejects_incomplete_entry(self):
        parser = NetrcParser("machine h login u password p\n")
        parser._entries["h"] = NetrcCredentials("h", "u", "")
        with pytest.raises(AssertionError):
            netrc.check_parser(parser)

    def test_check_planted_netrc_rejects(self):
        content, expected, names = netrc.plant_netrc(netrc.FLAG_DEFAULT, "h|u|p")
        parser = NetrcParser(content)
        netrc.check_planted_netrc(expected, names, parser)
        entries, default = expected
        wrong_entries = {"h": NetrcCredentials("h", "u", "q")}
        for wrong in ((wrong_entries, default), (entries, None), ({}, default)):
            with pytest.raises(AssertionError):
                netrc.check_planted_netrc(wrong, names, parser)
        with pytest.raises(AssertionError):
            netrc.check_planted_netrc(expected, names, _LostEntryParser(content))

    def test_check_round_trip_rejects(self):
        netrc.check_round_trip(["a", 'b"'], ["a", 'b"'], ["a", 'b"', "\n"])
        with pytest.raises(AssertionError):
            netrc.check_round_trip(["a"], ["a\\"], ["a", "\n"])
        with pytest.raises(AssertionError):
            netrc.check_round_trip(["a"], ["a"], ["a"])

    @pytest.mark.parametrize("host", ["Host", "host/path"])
    def test_check_host_rejects(self, host):
        with pytest.raises(AssertionError):
            netrc.check_host(host)

    def test_check_planted_host_rejects(self):
        url, host = netrc.plant_host("Gerrit.Example.org")
        assert host == "gerrit.example.org"
        with pytest.raises(AssertionError):
            netrc.check_planted_host(host, "gerrit.example.org:8080")
