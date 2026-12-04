# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation

"""Plumbing shared by the fuzz harnesses in this directory.

Each harness imports Atheris itself and passes the module in, so this
file imports nothing beyond the standard library and is not a harness.
"""

from __future__ import annotations

import atexit
import shutil
import sys
import tempfile
from collections.abc import Callable, Sequence
from pathlib import Path
from types import ModuleType

ASCII_DIGITS = frozenset("0123456789")


def decode(data: bytes) -> str:
    """Decode fuzz bytes as UTF-8; invalid bytes become lone surrogates."""
    return data.decode("utf-8", "surrogateescape")


def ascii_digits(text: str) -> bool:
    """Return True when ``text`` is one or more ASCII digits."""
    return bool(text) and all(char in ASCII_DIGITS for char in text)


def int_digit_limit() -> int:
    """Return the longest digit string int() converts, per sys settings."""
    return sys.get_int_max_str_digits() or sys.maxsize


def write_seeds(seeds: Sequence[bytes], directory: Path) -> None:
    """Write each seed to its own file in ``directory``."""
    for index, seed in enumerate(seeds):
        (directory / f"seed-{index:03d}").write_bytes(seed)


def run(
    atheris: ModuleType,
    test_one_input: Callable[[bytes], None],
    seeds: Sequence[bytes],
    argv: Sequence[str],
) -> None:
    """Fuzz ``test_one_input`` under the organisation's harness contract.

    Unless an argument names an existing file, the seeds are written to
    a temporary directory appended after any directories given.
    """
    args = list(argv[1:])
    if not any(not arg.startswith("-") and Path(arg).is_file() for arg in args):
        seed_dir = Path(tempfile.mkdtemp(prefix="fuzz-seeds-"))
        atexit.register(shutil.rmtree, seed_dir, True)
        write_seeds(seeds, seed_dir)
        args.append(str(seed_dir))
    atheris.instrument_all()
    atheris.Setup([argv[0], *args], test_one_input)
    atheris.Fuzz()
