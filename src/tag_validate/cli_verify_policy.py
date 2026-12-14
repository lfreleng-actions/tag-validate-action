# SPDX-FileCopyrightText: 2026 Linux Foundation
# SPDX-License-Identifier: Apache-2.0

"""
Input checks for the ``verify`` signing-key policy options.

``--require-key-type``, ``--require-rsa-bits`` and ``--require-hash``
are parsed here, before the tag is read, so an unknown name or a
malformed size fails as invalid input rather than as a failed tag.
"""

import typer

from .cli_runtime import reject_input
from .signing_facts import (
    DEFAULT_HASHES,
    DEFAULT_KEY_TYPES,
    DEFAULT_RSA_BITS,
    RESERVED_KEY_TYPES,
)
from .signing_policy import (
    SigningPolicy,
    SigningPolicyError,
    parse_hashes,
    parse_key_types,
    parse_rsa_bits,
)


def parse_signing_policy(
    require_cnsa_compliance: str | None,
    require_key_type: str | None,
    require_rsa_bits: str | None,
    require_hash: str | None,
    json_output: bool,
) -> SigningPolicy:
    """Parse policy options, applying the CNSA preset to unset options.

    Raises:
        typer.Exit: If an option is invalid, or the RSA size is not a
            whole number
    """
    try:
        cnsa = (require_cnsa_compliance or "").strip().lower()
        if cnsa not in ("", "true", "false"):
            raise SigningPolicyError(
                "require_cnsa_compliance must be 'true' or 'false'"
            )
        enabled = cnsa == "true"
        key_types_from_preset = enabled and not (require_key_type or "").strip()
        rsa_bits_from_preset = enabled and not (require_rsa_bits or "").strip()
        hashes_from_preset = enabled and not (require_hash or "").strip()
        key_type_value = (require_key_type or "").strip()
        rsa_bits_value = (require_rsa_bits or "").strip()
        hash_value = (require_hash or "").strip()
        policy = SigningPolicy(
            key_types=parse_key_types(
                key_type_value
                if key_type_value
                else ",".join(DEFAULT_KEY_TYPES)
                if key_types_from_preset
                else "any"
            ),
            rsa_bits=parse_rsa_bits(
                rsa_bits_value
                if rsa_bits_value
                else str(DEFAULT_RSA_BITS)
                if rsa_bits_from_preset
                else "0"
            ),
            hashes=parse_hashes(
                hash_value
                if hash_value
                else ",".join(DEFAULT_HASHES)
                if hashes_from_preset
                else "any"
            ),
            key_types_from_preset=key_types_from_preset,
            rsa_bits_from_preset=rsa_bits_from_preset,
            hashes_from_preset=hashes_from_preset,
        )
        reserved = sorted(RESERVED_KEY_TYPES.intersection(policy.key_types or []))
        if reserved:
            typer.echo(
                "::warning::The action cannot yet read ML-DSA keys; reserved "
                f"key type(s) {', '.join(reserved)} match no signature",
                err=True,
            )
        return policy
    except SigningPolicyError as e:
        raise reject_input(
            f"Invalid signing-key policy option: {e}", json_output
        ) from e
