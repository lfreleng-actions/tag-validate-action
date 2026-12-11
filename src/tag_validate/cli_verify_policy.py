# SPDX-FileCopyrightText: 2026 Linux Foundation
# SPDX-License-Identifier: Apache-2.0

"""
Input checks for the ``verify`` signing-key policy options.

``--require-key-type``, ``--require-rsa-bits`` and ``--require-hash``
are parsed here, before the tag is read, so an unknown name or a
malformed size fails as invalid input rather than as a failed tag.
"""

from .cli_runtime import reject_input
from .signing_facts import DEFAULT_HASHES, DEFAULT_KEY_TYPES, DEFAULT_RSA_BITS
from .signing_policy import (
    SigningPolicy,
    SigningPolicyError,
    parse_hashes,
    parse_key_types,
    parse_rsa_bits,
)


def parse_signing_policy(
    require_key_type: str | None,
    require_rsa_bits: str | None,
    require_hash: str | None,
    json_output: bool,
) -> SigningPolicy:
    """Parse the policy options; an option left as None takes its default.

    Raises:
        typer.Exit: If an option names an unknown key type or hash, or
            the RSA size is not a whole number
    """
    try:
        return SigningPolicy(
            key_types=parse_key_types(
                require_key_type
                if require_key_type is not None
                else ",".join(DEFAULT_KEY_TYPES)
            ),
            rsa_bits=parse_rsa_bits(
                require_rsa_bits
                if require_rsa_bits is not None
                else str(DEFAULT_RSA_BITS)
            ),
            hashes=parse_hashes(
                require_hash if require_hash is not None else ",".join(DEFAULT_HASHES)
            ),
        )
    except SigningPolicyError as e:
        raise reject_input(
            f"Invalid signing-key policy option: {e}", json_output
        ) from e
