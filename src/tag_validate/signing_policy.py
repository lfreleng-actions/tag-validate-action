# SPDX-FileCopyrightText: 2026 Linux Foundation
# SPDX-License-Identifier: Apache-2.0

"""
The signing-key policy: which key types, RSA sizes and hashes a tag
signature may use.

``require_key_type``, ``require_rsa_bits`` and ``require_hash`` are
parsed here, and a signature's facts are judged against them. A fact a
requirement in force needs, but which could not be read, fails it.
"""

from typing import NamedTuple

from .models import SignatureInfo, ValidationConfig
from .signing_facts import (
    DEFAULT_HASHES,
    DEFAULT_KEY_TYPES,
    DEFAULT_RSA_BITS,
    HASH_NAMES,
    KEY_TYPE_NAMES,
)

# Signature types a signed-tag requirement names
SIGNED_TYPES = ("gpg", "ssh", "gpg-unverifiable")

_NOT_MEASURED = " (the GPG key was not available to measure)"


class SigningPolicyError(ValueError):
    """A policy input holds an unknown name or a malformed number."""


class SigningPolicy(NamedTuple):
    """Parsed policy inputs; None or 0 switches a check off."""

    key_types: list[str] | None
    rsa_bits: int
    hashes: list[str] | None
    key_types_from_preset: bool = False
    rsa_bits_from_preset: bool = False
    hashes_from_preset: bool = False


def _parse_names(value: str, option: str, known: tuple[str, ...]) -> list[str] | None:
    """Parse a comma-separated list of names, where ``any`` alone is None."""
    names = [part.strip().lower() for part in value.split(",")]
    if not any(names):
        raise SigningPolicyError(f"{option} needs a value: a list of names or 'any'")
    if "any" in names:
        if len(names) > 1:
            raise SigningPolicyError(f"{option} cannot mix 'any' with other names")
        return None
    unknown = [name for name in names if name not in known]
    if unknown:
        raise SigningPolicyError(
            f"{option} has unknown name(s) {', '.join(repr(n) for n in unknown)}; "
            f"pass 'any' or names from {', '.join(known)}"
        )
    return list(dict.fromkeys(names))


def parse_key_types(value: str) -> list[str] | None:
    """Parse ``require_key_type``; None means any key type."""
    return _parse_names(value, "require_key_type", KEY_TYPE_NAMES)


def parse_hashes(value: str) -> list[str] | None:
    """Parse ``require_hash``; None means any hash."""
    return _parse_names(value, "require_hash", HASH_NAMES)


def parse_rsa_bits(value: str) -> int:
    """Parse ``require_rsa_bits``, a whole number where 0 means any size."""
    text = value.strip()
    if not text.isdigit() or not text.isascii():
        raise SigningPolicyError(
            f"require_rsa_bits must be a whole number of bits, or 0; got {value!r}"
        )
    return int(text)


def policy_applies(config: ValidationConfig, info: SignatureInfo) -> bool:
    """Whether the policy judges this signature.

    It does when signing is required, by the legacy flag or by naming a
    signed type, and the tag carries a signature of such a type.
    """
    required = config.require_signed or any(
        kind in (config.allowed_signature_types or []) for kind in SIGNED_TYPES
    )
    return required and info.type in SIGNED_TYPES


def policy_errors(info: SignatureInfo, policy: SigningPolicy) -> list[str]:
    """Return one message per requirement the signature fails.

    Messages name the fact found and the input that refused it; they
    never carry key material.
    """
    if not info.verified and _has_requirements(policy):
        if info.type == "ssh":
            return [
                "The signing key of an unverified SSH signature cannot be "
                "confirmed; an allowed-signers file is needed"
            ]
        if info.type == "gpg-unverifiable":
            return [
                "The signing key of an unverified signature cannot be "
                "confirmed because the GPG key was not available to verify "
                "or measure"
            ]
        return ["The signing key of an unverified signature cannot be confirmed"]

    unmeasured = _NOT_MEASURED if info.type == "gpg-unverifiable" else ""
    errors: list[str] = []
    key_type = info.signing_key_type
    if policy.key_types is not None and key_type not in policy.key_types:
        found = key_type if key_type in KEY_TYPE_NAMES else None
        preset = " (CNSA preset)" if policy.key_types_from_preset else ""
        errors.append(
            f"Tag signing key is {found or _unknown_type(key_type)}; "
            f"require_key_type{preset} allows "
            f"{', '.join(policy.key_types)}{unmeasured}"
        )
    if policy.rsa_bits and _may_be_rsa(info):
        bits = info.signing_key_bits
        if bits is None:
            preset = " (CNSA preset)" if policy.rsa_bits_from_preset else ""
            unestablished = (
                f" is {key_type}, which may hold an RSA key, and its"
                if key_type not in ("rsa", None)
                else ""
            )
            errors.append(
                f"Tag signing key{unestablished} size could not be determined; "
                f"require_rsa_bits{preset} needs an RSA key of at least "
                f"{policy.rsa_bits} bits{unmeasured}"
            )
        elif bits < policy.rsa_bits:
            preset = " (CNSA preset)" if policy.rsa_bits_from_preset else ""
            errors.append(
                f"Tag signing key is rsa with {bits} bits; require_rsa_bits{preset} "
                f"needs at least {policy.rsa_bits}"
            )
    if policy.hashes is not None and info.signing_hash not in policy.hashes:
        preset = " (CNSA preset)" if policy.hashes_from_preset else ""
        errors.append(
            f"Tag signature hash is {info.signing_hash or 'unknown'}; "
            f"require_hash{preset} allows {', '.join(policy.hashes)}"
        )
    return errors


def _has_requirements(policy: SigningPolicy) -> bool:
    """Whether at least one signing-key policy check is enabled."""
    return (
        policy.key_types is not None or policy.rsa_bits > 0 or policy.hashes is not None
    )


def _may_be_rsa(info: SignatureInfo) -> bool:
    """Whether the signing key cannot be established as non-RSA.

    OpenPGP names a key from its algorithm number, so any name a GPG
    signature carries other than ``rsa`` is a non-RSA algorithm or
    curve. An SSH key type outside the recognised names, such as a
    certificate, may wrap an RSA key, so it stays subject to
    ``require_rsa_bits``.
    """
    key_type = info.signing_key_type
    if key_type in ("rsa", None):
        return True
    if key_type in KEY_TYPE_NAMES:
        return False
    return info.type == "ssh"


def _unknown_type(key_type: str | None) -> str:
    """Describe a key type outside the recognised names."""
    if key_type in ("ecdsa", "eddsa"):
        return f"{key_type} on an unknown curve"
    return key_type or "of an unknown type"


def config_policy(config: ValidationConfig) -> SigningPolicy:
    """The policy a ValidationConfig carries."""
    fields = config.model_fields_set
    key_types_from_preset = config.require_key_type_from_preset
    rsa_bits_from_preset = config.require_rsa_bits_from_preset
    hashes_from_preset = config.require_hash_from_preset
    key_types = config.require_key_type
    rsa_bits = config.require_rsa_bits
    hashes = config.require_hash
    if config.require_cnsa_compliance:
        if "require_key_type" not in fields:
            key_types = [str(key_type) for key_type in DEFAULT_KEY_TYPES]
            key_types_from_preset = True
        if "require_rsa_bits" not in fields:
            rsa_bits = DEFAULT_RSA_BITS
            rsa_bits_from_preset = True
        if "require_hash" not in fields:
            hashes = [str(hash_name) for hash_name in DEFAULT_HASHES]
            hashes_from_preset = True
    return SigningPolicy(
        key_types,
        rsa_bits,
        hashes,
        key_types_from_preset,
        rsa_bits_from_preset,
        hashes_from_preset,
    )
