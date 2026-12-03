# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation

"""The locked build group stays in step with [build-system] requires.

The composite action builds the project without isolation, against
the backend that the 'build' dependency group pins in uv.lock.
"""

from __future__ import annotations

import tomllib
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent


def _load(name: str) -> dict:
    with (REPO_ROOT / name).open("rb") as handle:
        return tomllib.load(handle)


def test_build_group_mirrors_build_system_requires() -> None:
    pyproject = _load("pyproject.toml")
    requires = set(pyproject["build-system"]["requires"])
    assert set(pyproject["dependency-groups"]["build"]) == requires


def test_lock_holds_build_backend() -> None:
    packages = {package["name"] for package in _load("uv.lock")["package"]}
    assert {"hatchling", "hatch-vcs"} <= packages
