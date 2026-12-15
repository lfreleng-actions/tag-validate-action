# SPDX-FileCopyrightText: 2026 Linux Foundation
# SPDX-License-Identifier: Apache-2.0

"""
SSH signature parsing for Git tags.

Reads ``git verify-tag`` output for SSH-signed tags and inspects the
tag object itself for the signer's fingerprint, when that output lacks
it, and for the signing-key facts.
"""

import base64
import hashlib
import logging
import re
import struct
from pathlib import Path

from .models import SignatureInfo
from .signing_facts import (
    SSH_KEY_SIGNATURE_HASHES,
    SSH_KNOWN_KEY_TYPES,
    SSH_RSA_SIGNATURE_HASHES,
    SSH_SECURITY_KEY_HASH,
    SSH_SECURITY_KEY_NAMES,
    SigningFacts,
    ssh_hash_name,
    ssh_key_type,
    weaker_hash,
    wire_text,
)
from .ssh_armour import (
    _SSHSIG_HEADER_LEN,
    decode_ssh_signature,
)
from .ssh_armour import (
    SSH_SIG_HEADER as SSH_SIGNATURE_HEADER,
)
from .ssh_certificates import (
    plain_public_key,
    valid_ecdsa_certificate_key,
    wrapped_key_hash,
)
from .ssh_keys import valid_ecdsa_public_key

# Bound to the public module's name so log records keep reporting
# `tag_validate.signature` no matter which sibling module emits them.
logger = logging.getLogger(f"{__package__}.signature")

# Armour headers Git takes to start a tag's signature (gpg-interface.c).
_SIGNATURE_HEADERS = (
    "-----BEGIN PGP SIGNATURE-----",
    "-----BEGIN PGP MESSAGE-----",
    "-----BEGIN SIGNED MESSAGE-----",
    "-----BEGIN SSH SIGNATURE-----",
)
_OPENPGP_HEADERS = _SIGNATURE_HEADERS[:2]


# Wire format of an armoured SSH signature, per OpenSSH's PROTOCOL.sshsig:
#
#     byte[6]   MAGIC_PREAMBLE ("SSHSIG")
#     uint32    SIG_VERSION
#     string    publickey
#     string    namespace
#     string    reserved
#     string    hash_algorithm
#     string    signature
#
def _read_ssh_string(blob: bytes, offset: int) -> bytes:
    """Read one length-prefixed string from an SSH wire-format blob.

    Args:
        blob: Decoded signature bytes.
        offset: Byte offset of the 4-byte length prefix.

    Returns:
        The string body.

    Raises:
        ValueError: If the blob is too short for the declared length.
    """
    if offset + 4 > len(blob):
        raise ValueError("truncated SSH signature: no length prefix")
    (length,) = struct.unpack(">I", blob[offset : offset + 4])
    start = offset + 4
    end = start + length
    if end > len(blob):
        raise ValueError(
            f"truncated SSH signature: declared length {length} "
            f"exceeds remaining {len(blob) - start} bytes"
        )
    return blob[start:end]


def _read_ssh_strings(blob: bytes, offset: int, count: int) -> list[bytes]:
    """Read ``count`` consecutive length-prefixed strings from ``offset``.

    Raises:
        ValueError: If the blob ends before the last string does.
    """
    values = []
    for _ in range(count):
        value = _read_ssh_string(blob, offset)
        values.append(value)
        offset += 4 + len(value)
    return values


def _signature_start(text: str) -> int:
    """Return the offset of the signature Git would verify, or -1."""
    start = -1
    offset = 0
    for line in text.split("\n"):
        if line.startswith(_SIGNATURE_HEADERS):
            start = offset
        offset += len(line) + 1
    return start


def verifies_openpgp(tag_object: str) -> bool:
    """Return whether the signature Git verifies in a tag is OpenPGP.

    Only then does ``git verify-tag`` run ``gpg.program``.
    """
    start = _signature_start(tag_object)
    return start != -1 and tag_object.startswith(_OPENPGP_HEADERS, start)


def fingerprint_from_ssh_signature(armoured: str, plain: bool = False) -> str | None:
    """Derive the signer's SHA256 fingerprint from an armoured SSH signature.

    Git embeds the signer's public key in the signature itself, so the
    fingerprint can be computed without consulting an allowed-signers
    file or any external key registry. OpenSSH's SHA256 fingerprint is
    the base64-encoded SHA256 digest of the wire-format public key, with
    padding stripped -- the same value ``ssh-keygen -lf`` reports.

    Args:
        armoured: Text containing a ``-----BEGIN SSH SIGNATURE-----``
            block. Surrounding tag content is tolerated.
        plain: Fingerprint the plain key a certificate wraps, as OpenSSH
            reports a key it verifies, rather than the certificate.

    Returns:
        Fingerprint as ``"SHA256:..."``, or None when no complete,
        well-formed signature block is present, or, with ``plain``, its
        certificate is of a type not known.
    """
    blob = decode_ssh_signature(armoured, _signature_start(armoured))
    if blob is None:
        return None

    try:
        public_key = _read_ssh_string(blob, _SSHSIG_HEADER_LEN)
    except (ValueError, struct.error) as e:
        logger.debug(f"Could not read public key from SSH signature: {e}")
        return None

    if not public_key:
        logger.debug("SSH signature carries an empty public key")
        return None

    key = plain_public_key(public_key) if plain else public_key
    if key is None:
        return None

    digest = hashlib.sha256(key).digest()
    return f"SHA256:{base64.b64encode(digest).decode('ascii').rstrip('=')}"


def _rsa_modulus_bits(public_key: bytes, offset: int) -> int | None:
    """Return the bit length of an ``ssh-rsa`` key's modulus.

    The key holds the exponent and then the modulus, each a
    length-prefixed big-endian integer, after the type string.
    """
    try:
        _exponent, modulus = _read_ssh_strings(public_key, offset, 2)
    except (ValueError, struct.error):
        return None
    bits = int.from_bytes(modulus, "big").bit_length()
    return bits or None


def _signature_algorithm(signature: bytes) -> str | None:
    """Return the algorithm an SSH signature blob names, or None."""
    try:
        return wire_text(_read_ssh_string(signature, 0))
    except (ValueError, struct.error):
        return None


def _rsa_signature_hash(signature: bytes) -> str | None:
    """Return the hash named by an SSH RSA signature's algorithm.

    None when the algorithm is not recognised exactly: an arbitrary name,
    even one spelt like a hash such as ``sha512``, or an algorithm's name
    in another case, must not satisfy the policy.
    """
    return SSH_RSA_SIGNATURE_HASHES.get(_signature_algorithm(signature) or "")


def ssh_signing_facts(armoured: str) -> SigningFacts | None:
    """Read the key type, RSA size and hash from an armoured SSH signature.

    The hash is the weaker of the signature's ``hash_algorithm``, which
    digests the message, and the hash the key's own signature is made
    over: the one an RSA signature algorithm names, so ``ssh-rsa``
    reports ``sha1``; SHA-1 for DSA; and the curve's hash for ECDSA, so
    a P-384 key reports at most ``sha384``. A security key signs a SHA-256
    digest of the message, so its signature reports at most ``sha256``.
    Except for RSA, a signature not naming its key's own algorithm leaves
    the hash unknown. For a key type its name does not reveal, such as a
    certificate, the signature's own algorithm name stands in for the
    key's, and the hash is unknown when that name is not recognised.

    Returns:
        The facts, or None when no well-formed signature block is present.
    """
    blob = decode_ssh_signature(armoured, _signature_start(armoured))
    if blob is None:
        return None
    try:
        public_key, _namespace, _reserved, hash_algorithm, signature = (
            _read_ssh_strings(blob, _SSHSIG_HEADER_LEN, 5)
        )
        key_name = _read_ssh_string(public_key, 0)
    except (ValueError, struct.error) as e:
        logger.debug(f"Could not read SSH signature fields: {e}")
        return None

    key_type = ssh_key_type(key_name)
    if valid_ecdsa_certificate_key(public_key) is False:
        logger.debug("SSH certificate wraps an invalid ECDSA key")
        return SigningFacts(None, None, None)
    if key_type in {"ecdsa-p256", "ecdsa-p384", "ecdsa-p521"} and not (
        valid_ecdsa_public_key(public_key, key_name)
    ):
        logger.debug("SSH ECDSA key fields do not match its algorithm name")
        return SigningFacts(None, None, None)
    hash_name = ssh_hash_name(hash_algorithm)
    key_bits = None
    if key_type == "rsa":
        key_bits = _rsa_modulus_bits(public_key, 4 + len(key_name))
        hash_name = weaker_hash(hash_name, _rsa_signature_hash(signature))
    elif key_type in SSH_KNOWN_KEY_TYPES:
        if _signature_algorithm(signature) != wire_text(key_name):
            hash_name = None
        elif key_type in SSH_KEY_SIGNATURE_HASHES:
            hash_name = weaker_hash(hash_name, SSH_KEY_SIGNATURE_HASHES[key_type])
    else:
        hash_name = weaker_hash(
            hash_name, wrapped_key_hash(_signature_algorithm(signature), hash_name)
        )
    if wire_text(key_name) in SSH_SECURITY_KEY_NAMES:
        hash_name = weaker_hash(hash_name, SSH_SECURITY_KEY_HASH)
    return SigningFacts(key_type, key_bits, hash_name)


class SshSignatureMixin:
    """SSH signature parsing shared by :class:`SignatureDetector`."""

    # Supplied by SignatureDetector.__init__; declared so the mixin is
    # type-checkable on its own.
    repo_path: Path

    # Markers and patterns for SSH signature detection
    SSH_SIG_HEADER = SSH_SIGNATURE_HEADER
    SSH_KEY_PATTERN = re.compile(
        r"Good \"git\" signature for (.+?) with ([\w-]+) key (SHA256:[A-Za-z0-9+/=]+)",
        re.IGNORECASE,
    )

    async def _parse_ssh_signature(
        self, tag_name: str, verify_output: str, returncode: int | None = None
    ) -> SignatureInfo:
        """
        Parse SSH signature information from git verify-tag output.

        Args:
            tag_name: Name of the tag
            verify_output: Output from git verify-tag
            returncode: Exit status from git verify-tag, when available

        Returns:
            SignatureInfo with SSH details
        """
        logger.debug(f"Parsing SSH signature for tag {tag_name}")

        # Extract signer and key details
        signer_email = None
        key_id = None
        fingerprint = None

        match = self.SSH_KEY_PATTERN.search(verify_output)
        if match:
            signer_email = match.group(1)
            key_type = match.group(2)  # e.g., "ED25519", "RSA"
            fingerprint = match.group(3)  # SHA256 fingerprint
            key_id = f"{key_type}:{fingerprint}"

        # A matched principal and a successful Git exit are both required:
        # OpenSSH also prints "Good" when no allowed principal matched.
        is_valid = bool(
            match and "No principal matched." not in verify_output and returncode == 0
        )

        # If allowedSignersFile error, we know there's a signature but can't verify it
        if "gpg.ssh.allowedSignersFile needs to be configured" in verify_output:
            is_valid = False
            logger.debug(
                "SSH signature present but cannot be verified without allowedSignersFile"
            )

        # The signature in the tag object carries the signer's public key
        # and hash, whether or not an allowed-signers file is configured
        tag_object = await self._read_tag_object(tag_name)

        # If we couldn't parse the structured output, use the tag object
        if not fingerprint and tag_object:
            fingerprint = fingerprint_from_ssh_signature(tag_object)
            if fingerprint:
                key_id = f"SSH:{fingerprint}"

        facts = (ssh_signing_facts(tag_object) if tag_object else None) or (
            SigningFacts(None, None, None)
        )
        # Facts describe the key git verified, or nothing: a block whose
        # key is not the verified one leaves them unknown. OpenSSH reports
        # a certificate by the plain key it wraps, so compare that.
        if (
            match
            and tag_object
            and fingerprint_from_ssh_signature(tag_object, plain=True) != fingerprint
        ):
            logger.warning(
                f"SSH signature block in tag {tag_name} does not carry "
                f"the verified key {fingerprint}; signing-key facts unknown"
            )
            facts = SigningFacts(None, None, None)

        return SignatureInfo(
            type="ssh",
            verified=is_valid,
            signer_email=signer_email,
            key_id=key_id,
            fingerprint=fingerprint,
            signature_data=verify_output,
            **facts.as_update(),
        )

    async def _read_tag_object(self, tag_name: str) -> str | None:
        """Return the raw tag object, or None when it cannot be read."""
        # Resolved through the public module so that anything patching
        # `tag_validate.signature.run_git` still intercepts these calls.
        from . import signature

        try:
            result = signature.run_git(
                ["git", "cat-file", "tag", tag_name],
                cwd=self.repo_path,
                check=True,
            )
        except Exception as e:
            logger.debug(f"Failed to read tag object for {tag_name}: {e}")
            return None
        return result.stdout if isinstance(result.stdout, str) else None

    async def _extract_ssh_fingerprint_from_tag(self, tag_name: str) -> str | None:
        """
        Extract the SSH key fingerprint from the tag object.

        This is the fallback used when the fingerprint is absent from
        ``git verify-tag`` output, which happens whenever
        ``gpg.ssh.allowedSignersFile`` is unset: git then prints no
        ``Good "git" signature ... key SHA256:...`` line at all. The
        signature itself still carries the signer's public key, so the
        fingerprint is recoverable from the tag object alone.

        Args:
            tag_name: Name of the tag

        Returns:
            Fingerprint as ``"SHA256:..."``, or None when the tag carries
            no parseable SSH signature. Returning None matters: callers
            treat any truthy value as a real fingerprint and would
            otherwise report a registered key as unregistered.
        """
        tag_object = await self._read_tag_object(tag_name)
        if tag_object is None:
            return None

        fingerprint = fingerprint_from_ssh_signature(tag_object)
        if fingerprint:
            logger.debug(f"Derived SSH fingerprint from tag object: {fingerprint}")
        else:
            logger.debug(
                f"Could not derive an SSH fingerprint from tag object {tag_name}"
            )
        return fingerprint
