# SPDX-FileCopyrightText: 2026 Linux Foundation
# SPDX-License-Identifier: Apache-2.0

"""Tests for the signing-key facts read from SSH and GPG signatures."""

import base64
import hashlib
import struct
from pathlib import Path
from subprocess import CompletedProcess
from unittest.mock import Mock, patch

import pytest

from tag_validate.signature import SignatureDetector
from tag_validate.signature_ssh import (
    fingerprint_from_ssh_signature,
    ssh_signing_facts,
)
from tag_validate.signing_facts import ssh_key_type, weaker_hash
from tag_validate.signing_facts_gpg import (
    gpg_hash,
    gpg_key_shape,
    gpg_key_type,
    gpg_signing_facts,
)

SSH_KEYS = Path(__file__).parent / "example-keys" / "ssh"


def _string(value: bytes) -> bytes:
    """Encode one SSH wire-format string."""
    return struct.pack(">I", len(value)) + value


def _armour(
    public_key: bytes,
    hash_algorithm: bytes = b"sha512",
    signature: bytes | None = None,
) -> str:
    """Build an armoured SSHSIG block around a public key blob.

    By default the signature names the public key's own algorithm.
    """
    if signature is None:
        key_name = struct.unpack(">I", public_key[:4])[0]
        signature = _string(public_key[4 : 4 + key_name]) + _string(b"\x00" * 16)
    blob = (
        b"SSHSIG"
        + struct.pack(">I", 1)
        + _string(public_key)
        + _string(b"git")
        + _string(b"")
        + _string(hash_algorithm)
        + _string(signature)
    )
    body = base64.b64encode(blob).decode("ascii")
    lines = [body[i : i + 70] for i in range(0, len(body), 70)]
    return (
        "-----BEGIN SSH SIGNATURE-----\n"
        + "\n".join(lines)
        + "\n-----END SSH SIGNATURE-----\n"
    )


def _public_key_blob(name: str) -> bytes:
    """Return the wire-format public key from an example ``.pub`` file."""
    return base64.b64decode((SSH_KEYS / name).read_text().split()[1])


def _ssh_strings(blob: bytes) -> list[bytes]:
    """Decode all length-prefixed strings in a valid SSH key blob."""
    fields = []
    offset = 0
    while offset < len(blob):
        length = struct.unpack_from(">I", blob, offset)[0]
        start = offset + 4
        end = start + length
        fields.append(blob[start:end])
        offset = end
    return fields


def _certificate_key_blob(certificate_name: bytes, public_key: bytes) -> bytes:
    """Build the key fields OpenSSH certificates wrap around a plain key."""
    plain_fields = _ssh_strings(public_key)[1:]
    return b"".join(
        _string(field) for field in (certificate_name, b"nonce", *plain_fields)
    )


def _rsa_signature(algorithm: bytes) -> bytes:
    """Build an RSA signature blob naming its algorithm."""
    return _string(algorithm) + _string(b"\x00" * 16)


class TestSshKeyTypeNames:
    """SSH key type names map to the policy's names."""

    @pytest.mark.parametrize(
        "name,expected",
        [
            ("ssh-rsa", "rsa"),
            ("ssh-dss", "dsa"),
            ("ecdsa-sha2-nistp256", "ecdsa-p256"),
            ("ecdsa-sha2-nistp384", "ecdsa-p384"),
            ("ecdsa-sha2-nistp521", "ecdsa-p521"),
            ("ssh-ed25519", "ed25519"),
            ("sk-ecdsa-sha2-nistp256@openssh.com", "ecdsa-p256"),
            ("sk-ssh-ed25519@openssh.com", "ed25519"),
            ("sk-ecdsa-sha2-nistp384@attacker", "sk-ecdsa-sha2-nistp384@attacker"),
            ("sk-ecdsa-sha2-nistp256", "sk-ecdsa-sha2-nistp256"),
            ("sk-ssh-ed25519@example.org", "sk-ssh-ed25519@example.org"),
            ("sk-ecdsa-p384@openssh.com", "sk-ecdsa-p384@openssh.com"),
            ("Some-Other-Key", "some-other-key"),
            ("ECDSA-SHA2-NISTP384", None),
            (" ecdsa-sha2-nistp384 ", None),
            ("SSH-RSA", None),
            ("SK-SSH-ED25519@OPENSSH.COM", None),
            ("bad\nname", None),
            ("", None),
        ],
    )
    def test_maps(self, name, expected):
        assert ssh_key_type(name) == expected

    @pytest.mark.parametrize(
        "name",
        ["ecdsa-p384", "RSA", "mldsa-87", "ed25519"],
    )
    def test_unrecognised_name_spelt_like_a_policy_name_is_unknown(self, name):
        """A raw wire name cannot pass as the algorithm its spelling names."""
        assert ssh_key_type(name) is None


def _fingerprint(public_key: bytes) -> str:
    digest = hashlib.sha256(public_key).digest()
    return "SHA256:" + base64.b64encode(digest).decode("ascii").rstrip("=")


class TestVerifiedKeyFingerprint:
    """The fingerprint OpenSSH reports: a certificate's plain key's."""

    @pytest.mark.parametrize(
        "certificate,plain,fields",
        [
            (
                b"ssh-dss-cert-v01@openssh.com",
                b"ssh-dss",
                [b"p", b"q", b"g", b"y"],
            ),
            (
                b"sk-ecdsa-sha2-nistp256-cert-v01@openssh.com",
                b"sk-ecdsa-sha2-nistp256@openssh.com",
                [b"nistp256", b"\x04point", b"ssh:"],
            ),
            (
                b"sk-ssh-ed25519-cert-v01@openssh.com",
                b"sk-ssh-ed25519@openssh.com",
                [b"k" * 32, b"ssh:"],
            ),
        ],
    )
    def test_certificate_names_its_plain_key(self, certificate, plain, fields):
        body = b"".join(_string(field) for field in fields)
        blob = _string(certificate) + _string(b"nonce") + body + _string(b"rest")

        assert fingerprint_from_ssh_signature(
            _armour(blob), plain=True
        ) == _fingerprint(_string(plain) + body)

    def test_plain_key_is_fingerprinted_whole(self):
        blob = _public_key_blob("test_ecdsa_384.pub")

        assert fingerprint_from_ssh_signature(
            _armour(blob), plain=True
        ) == _fingerprint(blob)

    @pytest.mark.parametrize(
        "blob",
        [
            _string(b"ssh-xmss-cert-v01@openssh.com") + _string(b"nonce"),
            _string(b"ssh-ed25519-cert-v01@openssh.com") + _string(b"nonce"),
        ],
        ids=["unknown certificate type", "truncated certificate"],
    )
    def test_unreadable_certificate_has_no_fingerprint(self, blob):
        assert fingerprint_from_ssh_signature(_armour(blob), plain=True) is None


class TestSshSigningFacts:
    """Facts read from SSHSIG blobs built around real public keys."""

    @pytest.mark.parametrize(
        "public_key",
        [
            _string(b"ecdsa-sha2-nistp384"),
            _string(b"ecdsa-sha2-nistp384") + _string(b"nistp384"),
            _string(b"ecdsa-sha2-nistp384")
            + _string(b"nistp256")
            + _string(b"\x04" + b"\x00" * 96),
            _string(b"ecdsa-sha2-nistp384")
            + _string(b"nistp384")
            + _string(b"\x04" + b"\x00" * 96),
        ],
        ids=[
            "missing-curve-and-point",
            "missing-point",
            "conflicting-curve",
            "invalid-point",
        ],
    )
    def test_malformed_ecdsa_key_has_no_facts(self, public_key):
        armoured = _armour(
            public_key,
            b"sha512",
            _string(b"ecdsa-sha2-nistp384") + _string(b"\x00" * 16),
        )

        facts = ssh_signing_facts(armoured)

        assert facts is not None
        assert facts.key_type is None
        assert facts.key_bits is None
        assert facts.hash is None

    def test_compressed_ecdsa_point_has_no_facts(self):
        key_name, curve_name, point = _ssh_strings(
            _public_key_blob("test_ecdsa_384.pub")
        )
        compressed_point = bytes((2 | (point[-1] & 1),)) + point[1:49]
        public_key = b"".join(
            _string(field) for field in (key_name, curve_name, compressed_point)
        )
        armoured = _armour(
            public_key,
            b"sha512",
            _string(key_name) + _string(b"\x00" * 16),
        )

        facts = ssh_signing_facts(armoured)

        assert facts is not None
        assert facts.key_type is None
        assert facts.key_bits is None
        assert facts.hash is None

    @pytest.mark.parametrize(
        "pub,certificate,algorithm,security_key,malformation,expected_hash",
        [
            (
                "test_ecdsa_384.pub",
                b"ecdsa-sha2-nistp384-cert-v01@openssh.com",
                b"ecdsa-sha2-nistp384",
                False,
                None,
                "sha384",
            ),
            (
                "test_ecdsa_384.pub",
                b"ecdsa-sha2-nistp384-cert-v01@openssh.com",
                b"ecdsa-sha2-nistp384",
                False,
                "curve",
                None,
            ),
            (
                "test_ecdsa_256.pub",
                b"sk-ecdsa-sha2-nistp256-cert-v01@openssh.com",
                b"sk-ecdsa-sha2-nistp256@openssh.com",
                True,
                None,
                "sha256",
            ),
            (
                "test_ecdsa_256.pub",
                b"sk-ecdsa-sha2-nistp256-cert-v01@openssh.com",
                b"sk-ecdsa-sha2-nistp256@openssh.com",
                True,
                "compressed",
                None,
            ),
        ],
        ids=[
            "ordinary-certificate",
            "ordinary-certificate-mismatched-curve",
            "security-key-certificate",
            "security-key-certificate-compressed-point",
        ],
    )
    def test_ecdsa_certificate_facts_require_valid_wrapped_key(
        self,
        pub,
        certificate,
        algorithm,
        security_key,
        malformation,
        expected_hash,
    ):
        fields = _ssh_strings(_public_key_blob(pub))[1:]
        if security_key:
            fields.append(b"ssh:")
        if malformation == "curve":
            fields[0] = b"nistp256"
        elif malformation == "compressed":
            point = fields[1]
            fields[1] = bytes((2 | (point[-1] & 1),)) + point[1:49]
        public_key = b"".join(
            _string(field)
            for field in (certificate, b"nonce", *fields, b"certificate metadata")
        )
        armoured = _armour(
            public_key,
            b"sha512",
            _string(algorithm) + _string(b"\x00" * 16),
        )

        facts = ssh_signing_facts(armoured)

        assert facts is not None
        if expected_hash is None:
            assert facts == (None, None, None)
        else:
            assert facts.key_type == certificate.decode()
            assert facts.key_bits is None
            assert facts.hash == expected_hash

    @pytest.mark.parametrize(
        "pub,expected,hash_name",
        [
            ("test_ecdsa_256.pub", "ecdsa-p256", "sha256"),
            ("test_ecdsa_384.pub", "ecdsa-p384", "sha384"),
            ("test_ecdsa_521.pub", "ecdsa-p521", "sha512"),
            ("test_ed25519.pub", "ed25519", "sha512"),
        ],
    )
    def test_key_type(self, pub, expected, hash_name):
        facts = ssh_signing_facts(_armour(_public_key_blob(pub)))

        assert facts is not None
        assert facts.key_type == expected
        assert facts.key_bits is None
        assert facts.hash == hash_name

    @pytest.mark.parametrize(
        "pub,hash_algorithm,expected",
        [
            ("test_ecdsa_256.pub", b"sha512", "sha256"),
            ("test_ecdsa_384.pub", b"sha512", "sha384"),
            ("test_ecdsa_384.pub", b"sha256", "sha256"),
            ("test_ecdsa_521.pub", b"sha512", "sha512"),
        ],
    )
    def test_ecdsa_reports_weaker_of_prehash_and_curve_hash(
        self, pub, hash_algorithm, expected
    ):
        """ECDSA signs with its curve's hash, whatever the SSHSIG prehash."""
        facts = ssh_signing_facts(_armour(_public_key_blob(pub), hash_algorithm))

        assert facts is not None
        assert facts.hash == expected

    def test_dsa_reports_sha1(self):
        """An ssh-dss signature is made over SHA-1."""
        facts = ssh_signing_facts(_armour(_string(b"ssh-dss") + _string(b"\x01")))

        assert facts is not None
        assert facts.key_type == "dsa"
        assert facts.hash == "sha1"

    @pytest.mark.parametrize(
        "pub",
        [
            "test_ecdsa_256.pub",
            "test_ecdsa_384.pub",
            "test_ecdsa_521.pub",
            "test_ed25519.pub",
        ],
    )
    @pytest.mark.parametrize(
        "signature",
        [
            b"",
            _string(b""),
            _string(b"unknown-algorithm") + _string(b"\x00" * 16),
            _string(b"sk-ecdsa-sha2-nistp256@openssh.com") + _string(b"\x00" * 16),
            _string(b"rsa-sha2-512") + _string(b"\x00" * 16),
            _string(b"ECDSA-SHA2-NISTP384") + _string(b"\x00" * 16),
        ],
        ids=["none", "empty", "unknown", "other-key", "rsa", "upper-case"],
    )
    def test_signature_not_naming_the_key_algorithm_has_unknown_hash(
        self, pub, signature
    ):
        """Only a signature made with the key's own algorithm sets its hash."""
        facts = ssh_signing_facts(_armour(_public_key_blob(pub), b"sha512", signature))

        assert facts is not None
        assert facts.key_type is not None
        assert facts.hash is None

    @pytest.mark.parametrize(
        "key_name",
        [
            b"ssh-dss",
            b"sk-ecdsa-sha2-nistp256@openssh.com",
            b"sk-ssh-ed25519@openssh.com",
        ],
    )
    def test_other_key_types_need_their_own_signature_algorithm(self, key_name):
        facts = ssh_signing_facts(
            _armour(
                _string(key_name) + _string(b"\x01"),
                b"sha512",
                _string(b"ecdsa-sha2-nistp521") + _string(b"\x00" * 16),
            )
        )

        assert facts is not None
        assert facts.hash is None

    @pytest.mark.parametrize(
        "pub,bits", [("test_rsa_2048.pub", 2048), ("test_rsa_4096.pub", 4096)]
    )
    def test_rsa_size_measured(self, pub, bits):
        armoured = _armour(
            _public_key_blob(pub), signature=_rsa_signature(b"rsa-sha2-512")
        )

        facts = ssh_signing_facts(armoured)

        assert facts is not None
        assert facts.key_type == "rsa"
        assert facts.key_bits == bits
        assert facts.hash == "sha512"

    @pytest.mark.parametrize(
        "algorithm,hash_algorithm,expected",
        [
            (b"ssh-rsa", b"sha512", "sha1"),
            (b"rsa-sha2-256", b"sha512", "sha256"),
            (b"rsa-sha2-512", b"sha256", "sha256"),
            (b"rsa-sha2-512", b"sha512", "sha512"),
        ],
    )
    def test_rsa_reports_weaker_hash(self, algorithm, hash_algorithm, expected):
        armoured = _armour(
            _public_key_blob("test_rsa_4096.pub"),
            hash_algorithm=hash_algorithm,
            signature=_rsa_signature(algorithm),
        )

        facts = ssh_signing_facts(armoured)

        assert facts is not None
        assert facts.hash == expected

    @pytest.mark.parametrize(
        "algorithm", [b"sha512", b"sha384", b"rsa-sha2-384", b"unknown"]
    )
    def test_rsa_unrecognised_signature_algorithm_has_unknown_hash(self, algorithm):
        """A name spelt like a hash must not stand in for the RSA algorithm."""
        armoured = _armour(
            _public_key_blob("test_rsa_4096.pub"),
            hash_algorithm=b"sha512",
            signature=_rsa_signature(algorithm),
        )

        facts = ssh_signing_facts(armoured)

        assert facts is not None
        assert facts.key_type == "rsa"
        assert facts.hash is None

    def test_rsa_without_signature_algorithm_has_unknown_hash(self):
        facts = ssh_signing_facts(
            _armour(_public_key_blob("test_rsa_4096.pub"), signature=b"")
        )

        assert facts is not None
        assert facts.hash is None

    @pytest.mark.parametrize(
        "algorithm,hash_algorithm,expected",
        [
            (b"ecdsa-sha2-nistp384", b"sha512", "sha384"),
            (b"ecdsa-sha2-nistp256", b"sha512", "sha256"),
            (b"ecdsa-sha2-nistp521", b"sha512", "sha512"),
            (b"sk-ecdsa-sha2-nistp256@openssh.com", b"sha512", "sha256"),
            (b"sk-ssh-ed25519@openssh.com", b"sha512", "sha256"),
            (b"sk-ecdsa-sha2-nistp384@attacker", b"sha512", None),
            (b"ssh-rsa", b"sha512", "sha1"),
            (b"rsa-sha2-512", b"sha256", "sha256"),
            (b"ssh-dss", b"sha512", "sha1"),
            (b"ssh-ed25519", b"sha512", "sha512"),
            (b"ssh-ed25519", b"sha256", "sha256"),
            (b"unknown-algorithm", b"sha512", None),
            (b"", b"sha512", None),
        ],
    )
    def test_certificate_hash_from_signature_algorithm(
        self, algorithm, hash_algorithm, expected
    ):
        """A certificate's name hides its key; the signature's algorithm does not."""
        armoured = _armour(
            _certificate_key_blob(
                b"ecdsa-sha2-nistp384-cert-v01@openssh.com",
                _public_key_blob("test_ecdsa_384.pub"),
            ),
            hash_algorithm,
            _string(algorithm) + _string(b"\x00" * 16),
        )

        facts = ssh_signing_facts(armoured)

        assert facts is not None
        assert facts.key_type == "ecdsa-sha2-nistp384-cert-v01@openssh.com"
        assert facts.hash == expected

    @pytest.mark.parametrize(
        "key_name",
        [b"sk-ecdsa-sha2-nistp384@attacker", b"sk-ecdsa-sha2-nistp521@openssh.com"],
    )
    def test_invented_security_key_name_is_not_its_base_type(self, key_name):
        """Only the security-key names OpenSSH defines map to a base type."""
        facts = ssh_signing_facts(_armour(_string(key_name), b"sha512"))

        assert facts is not None
        assert facts.key_type == key_name.decode()
        assert facts.hash is None

    @pytest.mark.parametrize(
        "key_name,expected,pub",
        [
            (b"sk-ssh-ed25519@openssh.com", "ed25519", "test_ed25519.pub"),
            (
                b"sk-ecdsa-sha2-nistp256@openssh.com",
                "ecdsa-p256",
                "test_ecdsa_256.pub",
            ),
        ],
    )
    def test_security_key_reports_sha256(self, key_name, expected, pub):
        """A security key signs a SHA-256 digest, whatever the prehash."""
        key_fields = _ssh_strings(_public_key_blob(pub))[1:]
        public_key = b"".join(
            _string(field) for field in (key_name, *key_fields, b"ssh:")
        )
        facts = ssh_signing_facts(_armour(public_key, b"sha512"))

        assert facts is not None
        assert facts.key_type == expected
        assert facts.hash == "sha256"

    @pytest.mark.parametrize("algorithm", [b"ecdsa-p384", b"ecdsa-p521", b"ed25519"])
    def test_certificate_signature_named_like_a_policy_name_has_unknown_hash(
        self, algorithm
    ):
        """Only a recognised SSH algorithm name gives a certificate its hash."""
        armoured = _armour(
            _string(b"ecdsa-sha2-nistp384-cert-v01@openssh.com") + _string(b"\x01"),
            b"sha512",
            _string(algorithm) + _string(b"\x00" * 16),
        )

        facts = ssh_signing_facts(armoured)

        assert facts is not None
        assert facts.hash is None

    @pytest.mark.parametrize("name", [b"ecdsa-p384", b"mldsa-87"])
    def test_key_named_like_a_policy_name_is_unknown(self, name):
        """A block with no real key cannot borrow a policy name's facts."""
        facts = ssh_signing_facts(_armour(_string(name), b"sha512"))

        assert facts is not None
        assert facts.key_type is None
        assert facts.hash is None

    @pytest.mark.parametrize(
        "name", [b"ECDSA-SHA2-NISTP384", b" ecdsa-sha2-nistp384 ", b"Ssh-Ed25519"]
    )
    def test_key_name_matched_exactly(self, name):
        """A name an SSH algorithm's only once lower-cased or trimmed is unknown."""
        facts = ssh_signing_facts(_armour(_string(name), b"sha512"))

        assert facts is not None
        assert facts.key_type is None
        assert facts.hash is None

    @pytest.mark.parametrize("algorithm", [b"RSA-SHA2-512", b" rsa-sha2-512 "])
    def test_rsa_signature_algorithm_matched_exactly(self, algorithm):
        armoured = _armour(
            _public_key_blob("test_rsa_4096.pub"),
            hash_algorithm=b"sha512",
            signature=_rsa_signature(algorithm),
        )

        facts = ssh_signing_facts(armoured)

        assert facts is not None
        assert facts.hash is None

    @pytest.mark.parametrize(
        "algorithm", [b"ECDSA-SHA2-NISTP384", b" ecdsa-sha2-nistp384", b"RSA-SHA2-512"]
    )
    def test_certificate_signature_algorithm_matched_exactly(self, algorithm):
        armoured = _armour(
            _certificate_key_blob(
                b"ecdsa-sha2-nistp384-cert-v01@openssh.com",
                _public_key_blob("test_ecdsa_384.pub"),
            ),
            b"sha512",
            _string(algorithm) + _string(b"\x00" * 16),
        )

        facts = ssh_signing_facts(armoured)

        assert facts is not None
        assert facts.hash is None

    @pytest.mark.parametrize("hash_algorithm", [b"SHA512", b" sha512 ", b"Sha256"])
    def test_prehash_matched_exactly(self, hash_algorithm):
        facts = ssh_signing_facts(
            _armour(_public_key_blob("test_ed25519.pub"), hash_algorithm)
        )

        assert facts is not None
        assert facts.key_type == "ed25519"
        assert facts.hash is None

    @pytest.mark.parametrize(
        "pub,hash_algorithm",
        [
            ("test_ecdsa_384.pub", b"sha384"),
            ("test_ecdsa_521.pub", b"sha384"),
            ("test_ed25519.pub", b"sha384"),
            ("test_ed25519.pub", b"sha224"),
            ("test_ed25519.pub", b"sha1"),
        ],
    )
    def test_prehash_outside_sshsig_is_unknown(self, pub, hash_algorithm):
        """SSHSIG allows only sha256 and sha512; OpenSSH refuses the rest."""
        facts = ssh_signing_facts(_armour(_public_key_blob(pub), hash_algorithm))

        assert facts is not None
        assert facts.hash is None

    def test_rsa_prehash_outside_sshsig_is_unknown(self):
        facts = ssh_signing_facts(
            _armour(
                _public_key_blob("test_rsa_4096.pub"),
                b"sha384",
                _rsa_signature(b"rsa-sha2-512"),
            )
        )

        assert facts is not None
        assert facts.key_bits == 4096
        assert facts.hash is None

    def test_unrecognised_key_without_signature_has_unknown_hash(self):
        facts = ssh_signing_facts(_armour(_string(b"some-other-key"), signature=b""))

        assert facts is not None
        assert facts.key_type == "some-other-key"
        assert facts.hash is None

    def test_hash_read(self):
        armoured = _armour(_public_key_blob("test_ed25519.pub"), b"sha256")

        facts = ssh_signing_facts(armoured)

        assert facts is not None
        assert facts.hash == "sha256"

    def test_malformed_block_yields_none(self):
        assert ssh_signing_facts("no signature here") is None

    @pytest.mark.parametrize("prefix", ["", "Example: "])
    def test_reads_the_block_git_verifies(self, prefix):
        """A block quoted in the message cannot lend its key's facts."""
        quoted = _armour(
            _public_key_blob("test_rsa_4096.pub"),
            signature=_rsa_signature(b"rsa-sha2-512"),
        )
        tag_object = (
            "tag v1.0.0\n\n"
            + prefix
            + quoted
            + "\n"
            + _armour(_public_key_blob("test_ed25519.pub"), b"sha256")
        )

        facts = ssh_signing_facts(tag_object)

        assert facts is not None
        assert facts.key_type == "ed25519"
        assert facts.hash == "sha256"

    def test_ssh_block_before_another_signature_yields_none(self):
        tag_object = (
            "tag v1.0.0\n\n"
            + _armour(_public_key_blob("test_ecdsa_384.pub"))
            + "-----BEGIN PGP SIGNATURE-----\n\nAAAA\n"
            + "-----END PGP SIGNATURE-----\n"
        )

        assert ssh_signing_facts(tag_object) is None

    @pytest.mark.asyncio
    async def test_detector_reports_facts_from_tag_object(self, tmp_path):
        """Facts come from the tag object without an allowed-signers file."""
        verify = Mock(spec=CompletedProcess)
        verify.stderr = "error: gpg.ssh.allowedSignersFile needs to be configured"
        verify.stdout = ""
        verify.returncode = 1
        tag_object = Mock(spec=CompletedProcess)
        tag_object.stdout = "tag v1.0.0\n\n" + _armour(
            _public_key_blob("test_ecdsa_384.pub")
        )

        def run_git(args, **_kwargs):
            return tag_object if "cat-file" in args else verify

        with patch("tag_validate.signature.run_git", side_effect=run_git):
            info = await SignatureDetector(tmp_path).detect_signature("v1.0.0")

        assert info.type == "ssh"
        assert info.signing_key_type == "ecdsa-p384"
        assert info.signing_key_bits is None
        assert info.signing_hash == "sha384"

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "verified_pub,expected",
        [("test_ecdsa_384.pub", "ecdsa-p384"), ("test_ed25519.pub", None)],
    )
    async def test_detector_facts_need_the_verified_key(
        self, tmp_path, verified_pub, expected
    ):
        """Facts are unknown when the block's key is not the one git verified."""
        public_key = _public_key_blob(verified_pub)
        digest = hashlib.sha256(public_key).digest()
        fingerprint = base64.b64encode(digest).decode("ascii").rstrip("=")
        verify = Mock(spec=CompletedProcess)
        verify.stderr = (
            'Good "git" signature for test@example.org with ECDSA key '
            f"SHA256:{fingerprint}"
        )
        verify.stdout = ""
        verify.returncode = 0
        tag_object = Mock(spec=CompletedProcess)
        tag_object.stdout = "tag v1.0.0\n\n" + _armour(
            _public_key_blob("test_ecdsa_384.pub")
        )

        def run_git(args, **_kwargs):
            return tag_object if "cat-file" in args else verify

        with patch("tag_validate.signature.run_git", side_effect=run_git):
            info = await SignatureDetector(tmp_path).detect_signature("v1.0.0")

        assert info.type == "ssh"
        assert info.signing_key_type == expected


class TestWeakerHash:
    """The weaker of two hashes is reported."""

    @pytest.mark.parametrize(
        "first,second,expected",
        [
            ("sha512", "sha256", "sha256"),
            ("sha1", "sha512", "sha1"),
            ("sha512", "md5", "md5"),
            ("sha512", None, None),
        ],
    )
    def test_weaker(self, first, second, expected):
        assert weaker_hash(first, second) == expected


PRIMARY = "A" * 40
SUBKEY = "B" * 40

# A colon listing of an RSA-4096 primary key with a P-384 signing subkey
GPG_LISTING = (
    f"pub:u:4096:1:{PRIMARY[-16:]}:1700000000:::u:::scESC::::::23::0:\n"
    f"fpr:::::::::{PRIMARY}:\n"
    "uid:u::::1700000000::HASH::Test <test@example.org>::::::::::0:\n"
    f"sub:u:384:19:{SUBKEY[-16:]}:1700000000::::::s:::::nistp384::\n"
    f"fpr:::::::::{SUBKEY}:\n"
)


def _validsig(pk: str, hash_number: str, fpr: str = PRIMARY) -> str:
    return (
        "[GNUPG:] GOODSIG 0123456789ABCDEF Test <test@example.org>\n"
        f"[GNUPG:] VALIDSIG {fpr} 2024-01-01 1704132000 0 4 0 {pk} "
        f"{hash_number} 00 {PRIMARY}\n"
    )


class TestGpgNames:
    """OpenPGP algorithm and hash numbers map to the policy's names."""

    @pytest.mark.parametrize(
        "number,expected",
        [("2", "sha1"), ("8", "sha256"), ("9", "sha384"), ("10", "sha512")]
        + [("11", "sha224"), ("99", None)],
    )
    def test_hash(self, number, expected):
        assert gpg_hash(number) == expected

    @pytest.mark.parametrize(
        "algorithm,curve,expected",
        [
            ("1", None, "rsa"),
            ("17", None, "dsa"),
            ("19", "nistp256", "ecdsa-p256"),
            ("19", "nistp384", "ecdsa-p384"),
            ("19", "nistp521", "ecdsa-p521"),
            ("19", "brainpoolP384r1", "brainpoolp384r1"),
            ("19", "ecdsa-p384", None),
            ("19", "mldsa-87", None),
            ("19", None, "ecdsa"),
            ("22", "ed25519", "ed25519"),
            ("22", "ed448", "ed448"),
            ("22", "mldsa-87", None),
            ("22", None, "eddsa"),
            ("99", None, None),
        ],
    )
    def test_key_type(self, algorithm, curve, expected):
        assert gpg_key_type(algorithm, curve) == expected


class TestGpgKeyShape:
    """Length and curve come from the record the fingerprint names."""

    def test_primary_key(self):
        assert gpg_key_shape(GPG_LISTING, PRIMARY) == (4096, None)

    def test_subkey_matched_to_its_sub_record(self):
        assert gpg_key_shape(GPG_LISTING, SUBKEY.lower()) == (384, "nistp384")

    def test_unknown_key(self):
        assert gpg_key_shape(GPG_LISTING, "C" * 40) == (None, None)


class TestGpgSigningFacts:
    """The detector reports facts from VALIDSIG, the listing, or ERRSIG."""

    @pytest.fixture
    def listing(self):
        with patch(
            "tag_validate.signing_facts_gpg.signing_key_listing",
            return_value=GPG_LISTING,
        ) as listing:
            yield listing

    def test_rsa_primary(self, listing):
        facts = gpg_signing_facts(_validsig("1", "10"), None)

        assert facts == ("rsa", 4096, "sha512")
        listing.assert_called_once_with(None, PRIMARY, None, None)

    def test_ecdsa_subkey(self, listing, tmp_path):
        facts = gpg_signing_facts(_validsig("19", "9", SUBKEY), tmp_path)

        assert facts == ("ecdsa-p384", None, "sha384")
        listing.assert_called_once_with(tmp_path, SUBKEY, None, None)

    @pytest.mark.parametrize("curve", ["ecdsa-p384", "mldsa-87"])
    def test_policy_name_curve_does_not_become_a_key_type(self, curve):
        fake_listing = GPG_LISTING.replace("nistp384", curve)
        with patch(
            "tag_validate.signing_facts_gpg.signing_key_listing",
            return_value=fake_listing,
        ):
            facts = gpg_signing_facts(_validsig("19", "9", SUBKEY), None)

        assert facts == (None, None, "sha384")

    def test_dsa_needs_no_listing(self, listing):
        facts = gpg_signing_facts(_validsig("17", "2"), None)

        assert facts == ("dsa", None, "sha1")
        listing.assert_not_called()

    def test_size_unknown_when_key_not_listed(self):
        with patch(
            "tag_validate.signing_facts_gpg.signing_key_listing", return_value=""
        ):
            facts = gpg_signing_facts(_validsig("1", "8"), None)

        assert facts == ("rsa", None, "sha256")

    @pytest.mark.parametrize(
        "pk,expected", [("1", "rsa"), ("19", "ecdsa"), ("22", "eddsa")]
    )
    def test_errsig_gives_algorithm_and_hash_only(self, listing, pk, expected):
        output = f"[GNUPG:] ERRSIG 0123456789ABCDEF {pk} 10 00 1704132000 9\n"

        facts = gpg_signing_facts(output, None)

        assert facts == (expected, None, "sha512")
        listing.assert_not_called()

    def test_errsig_wins_over_another_signatures_validsig(self, listing):
        # Detection calls this tag unverifiable, so the verified key's
        # RSA-4096 and SHA-512 facts must not stand in for the missing key.
        output = "[GNUPG:] ERRSIG 0123456789ABCDEF 1 8 00 1704132000 9\n" + _validsig(
            "1", "10"
        )

        facts = gpg_signing_facts(output, None)

        assert facts == ("rsa", None, "sha256")
        listing.assert_not_called()

    @pytest.mark.asyncio
    async def test_detector_reports_facts(self, listing, tmp_path):
        verify = Mock(spec=CompletedProcess)
        verify.stderr = _validsig("1", "10")
        verify.stdout = ""

        with patch("tag_validate.signature.run_git", return_value=verify):
            info = await SignatureDetector(tmp_path).detect_signature("v1.0.0")

        assert info.type == "gpg"
        assert info.signing_key_type == "rsa"
        assert info.signing_key_bits == 4096
        assert info.signing_hash == "sha512"
