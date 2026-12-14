# SPDX-FileCopyrightText: 2026 Linux Foundation
# SPDX-License-Identifier: Apache-2.0

"""OpenSSH certificates: the key one wraps and the hash it signs over.

OpenSSH identifies a certificate by the plain key inside it: the
fingerprint it reports on verifying a signature is that key's, never
the certificate's (``sshkey_fingerprint`` serialises keys as plain).
"""

import struct

from .signing_facts import (
    SSH_EDDSA_KEY_TYPES,
    SSH_KEY_SIGNATURE_HASHES,
    SSH_RSA_SIGNATURE_HASHES,
    SSH_SECURITY_KEY_HASH,
    SSH_SECURITY_KEY_NAMES,
    ssh_key_type,
)
from .ssh_keys import valid_ecdsa_public_key

_CERT_SUFFIX = b"-cert-v01@openssh.com"

# Certificate types (PROTOCOL.certkeys): the plain key type each wraps,
# and how many of the key's own fields follow the nonce.
_CERTIFICATE_KEYS = {
    b"ssh-rsa-cert-v01@openssh.com": (b"ssh-rsa", 2),
    b"ssh-dss-cert-v01@openssh.com": (b"ssh-dss", 4),
    b"ecdsa-sha2-nistp256-cert-v01@openssh.com": (b"ecdsa-sha2-nistp256", 2),
    b"ecdsa-sha2-nistp384-cert-v01@openssh.com": (b"ecdsa-sha2-nistp384", 2),
    b"ecdsa-sha2-nistp521-cert-v01@openssh.com": (b"ecdsa-sha2-nistp521", 2),
    b"ssh-ed25519-cert-v01@openssh.com": (b"ssh-ed25519", 1),
    b"sk-ecdsa-sha2-nistp256-cert-v01@openssh.com": (
        b"sk-ecdsa-sha2-nistp256@openssh.com",
        3,
    ),
    b"sk-ssh-ed25519-cert-v01@openssh.com": (b"sk-ssh-ed25519@openssh.com", 2),
}

_ECDSA_CERTIFICATE_KEY_TYPES = frozenset(
    {
        b"ecdsa-sha2-nistp256",
        b"ecdsa-sha2-nistp384",
        b"ecdsa-sha2-nistp521",
        b"sk-ecdsa-sha2-nistp256@openssh.com",
    }
)


def _strings(blob: bytes, count: int) -> list[bytes]:
    """Read ``count`` length-prefixed strings from the start of ``blob``.

    Raises:
        ValueError: If the blob ends before the last string does.
    """
    values = []
    offset = 0
    for _ in range(count):
        if offset + 4 > len(blob):
            raise ValueError("truncated SSH key: no length prefix")
        (length,) = struct.unpack_from(">I", blob, offset)
        end = offset + 4 + length
        if end > len(blob):
            raise ValueError("truncated SSH key: string exceeds the blob")
        values.append(blob[offset + 4 : end])
        offset = end
    return values


def plain_public_key(public_key: bytes) -> bytes | None:
    """Return the plain key a certificate wraps, or a plain key as it is.

    Returns:
        The wire-format plain public key, or None when the blob is
        malformed or a certificate of a type not listed.
    """
    try:
        (key_name,) = _strings(public_key, 1)
        layout = _CERTIFICATE_KEYS.get(key_name)
        if layout is None:
            return None if key_name.endswith(_CERT_SUFFIX) else public_key
        plain_name, field_count = layout
        # Skip the type name and the nonce that precede the key's fields
        fields = _strings(public_key, 2 + field_count)[2:]
    except ValueError:
        return None
    return b"".join(
        struct.pack(">I", len(value)) + value for value in (plain_name, *fields)
    )


def valid_ecdsa_certificate_key(public_key: bytes) -> bool | None:
    """Validate a certificate's wrapped ECDSA key, if it has one."""
    try:
        (key_name,) = _strings(public_key, 1)
    except ValueError:
        return None
    layout = _CERTIFICATE_KEYS.get(key_name)
    if layout is None or layout[0] not in _ECDSA_CERTIFICATE_KEY_TYPES:
        return None
    plain_key = plain_public_key(public_key)
    return plain_key is not None and valid_ecdsa_public_key(plain_key, layout[0])


def wrapped_key_hash(algorithm: str | None, prehash: str | None) -> str | None:
    """Return the hash an SSH signature is made over, from its algorithm.

    Used for a key type the public key's name does not reveal, such as
    a certificate: the signature still names the algorithm of the key
    that made it. None when that algorithm is not recognised.
    """
    algorithm = algorithm or ""
    if algorithm in SSH_RSA_SIGNATURE_HASHES:
        return SSH_RSA_SIGNATURE_HASHES[algorithm]
    key_type = ssh_key_type(algorithm)
    if key_type in SSH_KEY_SIGNATURE_HASHES:
        return SSH_KEY_SIGNATURE_HASHES[key_type]
    if key_type in SSH_EDDSA_KEY_TYPES:
        if algorithm in SSH_SECURITY_KEY_NAMES:
            return SSH_SECURITY_KEY_HASH
        return prehash
    return None
