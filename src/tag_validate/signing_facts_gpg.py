# SPDX-FileCopyrightText: 2026 Linux Foundation
# SPDX-License-Identifier: Apache-2.0

"""Signing-key facts of GPG signatures, from GnuPG's status and listings."""

from __future__ import annotations

from pathlib import Path

from .gpg_trust import signing_key_listing
from .signing_facts import SigningFacts, safe_name

# OpenPGP public-key algorithm numbers, as GnuPG's status lines give
# them. ECDSA and EdDSA keys are named by their curve once it is known.
_OPENPGP_ALGORITHMS = {
    "1": "rsa",
    "2": "rsa",
    "3": "rsa",
    "17": "dsa",
    "19": "ecdsa",
    "22": "eddsa",
    "27": "ed25519",
    "28": "ed448",
}

_OPENPGP_HASHES = {
    "1": "md5",
    "2": "sha1",
    "3": "ripemd160",
    "8": "sha256",
    "9": "sha384",
    "10": "sha512",
    "11": "sha224",
}

_GPG_CURVES = {
    "nistp256": "ecdsa-p256",
    "nistp384": "ecdsa-p384",
    "nistp521": "ecdsa-p521",
    "ed25519": "ed25519",
    "ed448": "ed448",
}

_KEY_TYPE_NAMES = frozenset(
    {"rsa", "dsa", "mldsa-44", "mldsa-65", "mldsa-87", *_GPG_CURVES.values()}
)


def gpg_hash(number: str) -> str | None:
    """Map an OpenPGP hash algorithm number to its name."""
    return _OPENPGP_HASHES.get(number)


def gpg_key_type(algorithm: str, curve: str | None) -> str | None:
    """Map an OpenPGP algorithm number, and its curve, to a key-type name.

    An ECDSA or EdDSA key whose curve is unknown is named by its bare
    algorithm, ``ecdsa`` or ``eddsa``, which no policy accepts. A curve
    outside the known set is named in lower case.
    """
    family = _OPENPGP_ALGORITHMS.get(algorithm)
    if family not in ("ecdsa", "eddsa"):
        return family
    name = safe_name(curve)
    if name is None:
        return family
    key_type = _GPG_CURVES.get(name)
    if key_type is not None:
        return key_type
    return None if name in _KEY_TYPE_NAMES else name


def gpg_key_shape(listing: str, fingerprint: str) -> tuple[int | None, str | None]:
    """Return the length and curve of one key in a colon listing.

    The key is the ``pub`` or ``sub`` record whose following ``fpr``
    record matches ``fingerprint``, so a signing subkey is matched to
    its own record. Field 3 is the key length and field 17 the curve.

    Returns:
        ``(bits, curve)``, each None when absent.
    """
    wanted = fingerprint.upper()
    pending: list[str] | None = None
    for line in listing.splitlines():
        record = line.split(":")
        if record[0] in ("pub", "sub"):
            pending = record
        elif record[0] == "fpr" and len(record) > 9 and pending is not None:
            if record[9].upper() == wanted:
                length = pending[2] if len(pending) > 2 else ""
                curve = pending[16] if len(pending) > 16 else ""
                return (int(length) if length.isdigit() else None, curve or None)
            pending = None
    return None, None


def _status_fields(verify_output: str, keyword: str) -> list[str] | None:
    """Return the fields after a status keyword, or None when absent."""
    for line in verify_output.splitlines():
        parts = line.split()
        if parts[:2] == ["[GNUPG:]", keyword]:
            return parts[2:]
    return None


def gpg_signing_facts(
    verify_output: str,
    gnupg_home: Path | None,
    program: str | None = None,
    cwd: Path | None = None,
) -> SigningFacts:
    """Read the key type, RSA size and hash of a GPG signature.

    ``VALIDSIG`` gives the algorithm and hash; the key's length and
    curve come from listing the signing key, which may be a subkey,
    with the ``program``, home and working directory that verified it.
    Without the key, ``ERRSIG`` gives the algorithm and hash only.

    ``ERRSIG`` is read first, as signature detection classifies the
    tag as unverifiable whenever it appears: a key that verified
    another signature on the tag must not lend its facts.
    """
    # <keyid> <pkalgo> <hashalgo> <class> <time> <rc> [<fpr>]
    errsig = _status_fields(verify_output, "ERRSIG")
    if errsig is not None:
        if len(errsig) >= 3:
            return SigningFacts(
                gpg_key_type(errsig[1], None), None, gpg_hash(errsig[2])
            )
        return SigningFacts(None, None, None)
    # <fpr> <date> <ts> <expire> <ver> <reserved> <pk> <hash> <class> <primary>
    fields = _status_fields(verify_output, "VALIDSIG")
    if fields and len(fields) >= 8:
        fingerprint, algorithm, hash_number = fields[0], fields[6], fields[7]
        bits, curve = None, None
        if gpg_key_type(algorithm, None) in ("rsa", "ecdsa", "eddsa"):
            listing = signing_key_listing(gnupg_home, fingerprint, program, cwd)
            bits, curve = gpg_key_shape(listing, fingerprint)
        key_type = gpg_key_type(algorithm, curve)
        return SigningFacts(
            key_type, bits if key_type == "rsa" else None, gpg_hash(hash_number)
        )
    return SigningFacts(None, None, None)
