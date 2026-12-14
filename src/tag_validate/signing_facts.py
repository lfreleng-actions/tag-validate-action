# SPDX-FileCopyrightText: 2026 Linux Foundation
# SPDX-License-Identifier: Apache-2.0

"""
Signing-key facts read from a tag's signature.

A signature names its key type, the RSA modulus size where the key is
RSA, and the hash it was made over. These facts feed the signing-key
policy and the action's outputs; this module holds the type shared by
the SSH and GPG parsers and the name mappings they use.
"""

import re
from typing import Any, NamedTuple

# Hash names the policy recognises, weakest first.
HASH_NAMES = ("sha1", "sha224", "sha256", "sha384", "sha512")

# The only message hashes the SSHSIG format allows (PROTOCOL.sshsig).
SSHSIG_HASH_NAMES = frozenset({"sha256", "sha512"})

# Key-type names the policy recognises.
KEY_TYPE_NAMES = (
    "rsa",
    "dsa",
    "ecdsa-p256",
    "ecdsa-p384",
    "ecdsa-p521",
    "ed25519",
    "ed448",
    "mldsa-44",
    "mldsa-65",
    "mldsa-87",
)

RESERVED_KEY_TYPES = frozenset({"mldsa-44", "mldsa-65", "mldsa-87"})

# The default policy meets the CNSA 1.0 interim suite.
DEFAULT_KEY_TYPES = ("rsa", "ecdsa-p384", "ecdsa-p521")
DEFAULT_RSA_BITS = 3072
DEFAULT_HASHES = ("sha384", "sha512")

# Names taken from a signature are attacker-controlled, and end up in
# step outputs and error messages, so anything outside this shape is
# treated as unknown rather than echoed.
_SAFE_NAME = re.compile(r"[a-z0-9][a-z0-9@._+-]{0,63}")

_SSH_KEY_TYPES = {
    "ssh-rsa": "rsa",
    "ssh-dss": "dsa",
    "ecdsa-sha2-nistp256": "ecdsa-p256",
    "ecdsa-sha2-nistp384": "ecdsa-p384",
    "ecdsa-sha2-nistp521": "ecdsa-p521",
    "ssh-ed25519": "ed25519",
    "ssh-ed448": "ed448",
    "sk-ecdsa-sha2-nistp256@openssh.com": "ecdsa-p256",
    "sk-ssh-ed25519@openssh.com": "ed25519",
}

# OpenSSH's security-key (FIDO) types. The authenticator signs a SHA-256
# digest of the message, whatever hash the SSHSIG block names.
SSH_SECURITY_KEY_NAMES = frozenset(
    {"sk-ecdsa-sha2-nistp256@openssh.com", "sk-ssh-ed25519@openssh.com"}
)
SSH_SECURITY_KEY_HASH = "sha256"

# The algorithm name at the start of an SSH RSA signature names its hash.
SSH_RSA_SIGNATURE_HASHES = {
    "ssh-rsa": "sha1",
    "rsa-sha2-256": "sha256",
    "rsa-sha2-512": "sha512",
}

# DSA and ECDSA keys fix the hash their SSH signature is made over:
# SHA-1 for ssh-dss, and the curve's own hash for ECDSA (RFC 5656).
SSH_KEY_SIGNATURE_HASHES = {
    "dsa": "sha1",
    "ecdsa-p256": "sha256",
    "ecdsa-p384": "sha384",
    "ecdsa-p521": "sha512",
}

# Key types read from an SSH public key name; any other name, such as a
# certificate's, says nothing about the key it wraps.
SSH_KNOWN_KEY_TYPES = frozenset(_SSH_KEY_TYPES.values())

# EdDSA signs the SSHSIG prehash itself, so that is the hash judged.
SSH_EDDSA_KEY_TYPES = frozenset({"ed25519", "ed448"})


class SigningFacts(NamedTuple):
    """Key type, RSA size and hash of one signature; None when unknown."""

    key_type: str | None
    key_bits: int | None
    hash: str | None

    def as_update(self) -> dict[str, Any]:
        """Return the facts as a :class:`SignatureInfo` field update."""
        return {
            "signing_key_type": self.key_type,
            "signing_key_bits": self.key_bits,
            "signing_hash": self.hash,
        }


def safe_name(value: str | bytes | None) -> str | None:
    """Return a lower-case name, or None when empty or not a plain token."""
    if value is None:
        return None
    if isinstance(value, bytes):
        value = value.decode("ascii", "replace")
    name = value.strip().lower()
    return name if _SAFE_NAME.fullmatch(name) else None


def weaker_hash(first: str | None, second: str | None) -> str | None:
    """Return the weaker of two hash names.

    A name outside :data:`HASH_NAMES` counts as the weakest, so it is
    reported and can never satisfy the policy. None, an undetermined
    hash, wins over everything.
    """
    if first is None or second is None:
        return None
    for name in (first, second):
        if name not in HASH_NAMES:
            return name
    return min(first, second, key=HASH_NAMES.index)


def wire_text(value: str | bytes | None) -> str | None:
    """Return a name read from a signature exactly as it is spelt.

    Algorithm names on the SSH wire are case-sensitive and carry no
    padding, so they are matched as given; :func:`safe_name` only
    shapes a name for display. None when absent or not ASCII.
    """
    if isinstance(value, bytes):
        try:
            return value.decode("ascii")
        except UnicodeDecodeError:
            return None
    return value


def ssh_key_type(name: str | bytes) -> str | None:
    """Map an SSH public key type name to the policy's key-type name.

    The name must match an SSH algorithm exactly, case and whitespace
    included. The security-key types OpenSSH defines map to their base
    type. Other names, an unrecognised ``sk-`` name included, are
    returned in lower case: a name is matched whole, never by stripping
    a prefix or suffix. A name that becomes an SSH algorithm's only once
    lower-cased or trimmed, such as ``ECDSA-SHA2-NISTP384``, names no
    algorithm, so it is unknown rather than passed off as that one; so
    is a name spelt like a policy name, such as ``ecdsa-p384``.
    """
    raw = wire_text(name)
    if raw in _SSH_KEY_TYPES:
        return _SSH_KEY_TYPES[raw]
    key_name = safe_name(raw)
    if key_name is None or key_name in _SSH_KEY_TYPES or key_name in KEY_TYPE_NAMES:
        return None
    return key_name


def ssh_hash_name(name: str | bytes) -> str | None:
    """Return the hash an SSHSIG block names, matched exactly.

    SSHSIG allows only ``sha256`` and ``sha512``, and OpenSSH refuses to
    make or verify a signature over any other hash. Another hash name,
    such as ``sha384``, is therefore unknown, as is a name that becomes
    an allowed one only once lower-cased or trimmed, such as ``SHA512``.
    Any other name is reported in lower case, and as it is not a hash
    name it never satisfies the policy.
    """
    raw = wire_text(name)
    if raw in SSHSIG_HASH_NAMES:
        return raw
    hash_name = safe_name(raw)
    if hash_name is None or hash_name in HASH_NAMES:
        return None
    return hash_name
