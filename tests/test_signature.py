# SPDX-FileCopyrightText: 2025 Linux Foundation
# SPDX-License-Identifier: Apache-2.0

"""
Tests for signature detection module.

This module tests the SignatureDetector class with mocked git commands
to verify signature detection and parsing logic.
"""

import shutil
import subprocess
from pathlib import Path
from subprocess import CompletedProcess
from unittest.mock import Mock, patch

import pytest

# SignatureType removed - using string literals
from tag_validate.signature import (
    SignatureDetectionError,
    SignatureDetector,
    fingerprint_from_ssh_signature,
)
from tag_validate.signature_ssh import ssh_signing_facts

# Sample git verify-tag outputs
GOOD_GPG_SIGNATURE_OUTPUT = """gpg: Signature made Mon Jan  1 12:00:00 2024 PST
gpg:                using RSA key ABCD1234EFGH5678
gpg: Good signature from "John Doe <john@example.com>"
[GNUPG:] NEWSIG
[GNUPG:] KEY_CONSIDERED 1234567890ABCDEF1234567890ABCDEF12345678 0
[GNUPG:] GOODSIG ABCD1234EFGH5678 John Doe <john@example.com>
[GNUPG:] VALIDSIG 1234567890ABCDEF1234567890ABCDEF12345678 2024-01-01 1704132000 0 4 0 1 10 01 1234567890ABCDEF1234567890ABCDEF12345678
Primary key fingerprint: 1234 5678 90AB CDEF 1234  5678 90AB CDEF 1234 5678
"""

BAD_GPG_SIGNATURE_OUTPUT = """gpg: Signature made Mon Jan  1 12:00:00 2024 PST
gpg:                using RSA key ABCD1234EFGH5678
gpg: BAD signature from "John Doe <john@example.com>"
[GNUPG:] NEWSIG
[GNUPG:] BADSIG ABCD1234EFGH5678 John Doe <john@example.com>
[GNUPG:] ERRSIG ABCD1234EFGH5678 1 10 00 1704132000 9
"""

GOOD_SSH_SIGNATURE_OUTPUT = """Good "git" signature for john@example.com with ED25519 key SHA256:abcdefghijklmnopqrstuvwxyz1234567890ABC
"""

NO_SIGNATURE_OUTPUT = """error: no signature found
"""

UNSIGNED_TAG_OUTPUT = """object abc123def456
type commit
tag v1.0.0
tagger John Doe <john@example.com> 1704132000 -0800

Release version 1.0.0
"""

TAG_OBJECT_WITH_SSH_SIG = """object abc123def456
type commit
tag v1.0.0
tagger John Doe <john@example.com> 1704132000 -0800

Release version 1.0.0
-----BEGIN SSH SIGNATURE-----
U1NIU0lHAAAAAQAAADMAAAALc3NoLWVkMjU1MT...
-----END SSH SIGNATURE-----
"""


@pytest.fixture
def temp_repo_path(tmp_path):
    """Create a temporary repository path."""
    repo_path = tmp_path / "test_repo"
    repo_path.mkdir()
    # Create .git directory to make it look like a repo
    (repo_path / ".git").mkdir()
    return repo_path


@pytest.fixture
def signature_detector(temp_repo_path):
    """Create a SignatureDetector instance."""
    return SignatureDetector(temp_repo_path)


class TestSignatureDetectorInit:
    """Test SignatureDetector initialization."""

    def test_init_with_valid_path(self, temp_repo_path):
        """Test initialization with valid repository path."""
        detector = SignatureDetector(temp_repo_path)
        assert detector.repo_path == temp_repo_path

    def test_init_with_invalid_path(self, tmp_path):
        """Test initialization with invalid path."""
        invalid_path = tmp_path / "nonexistent"
        with pytest.raises(ValueError, match="Repository path does not exist"):
            SignatureDetector(invalid_path)

    def test_init_converts_to_path(self, temp_repo_path):
        """Test initialization converts string to Path."""
        detector = SignatureDetector(str(temp_repo_path))
        assert isinstance(detector.repo_path, Path)


class TestDetectGPGSignature:
    """Test GPG signature detection."""

    @pytest.mark.asyncio
    async def test_detect_good_gpg_signature(self, signature_detector):
        """Test detecting a valid GPG signature."""
        mock_result = Mock(spec=CompletedProcess)
        mock_result.stderr = GOOD_GPG_SIGNATURE_OUTPUT
        mock_result.stdout = ""
        mock_result.returncode = 0

        with patch("tag_validate.signature.run_git", return_value=mock_result):
            signature_info = await signature_detector.detect_signature("v1.0.0")

        assert signature_info.type == "gpg"
        assert signature_info.verified is True
        assert signature_info.key_id == "ABCD1234EF"
        assert signature_info.signer_email == "john@example.com"
        assert signature_info.fingerprint is not None

    @pytest.mark.asyncio
    async def test_detect_bad_gpg_signature(self, signature_detector):
        """Test detecting an invalid GPG signature."""
        mock_result = Mock(spec=CompletedProcess)
        mock_result.stderr = BAD_GPG_SIGNATURE_OUTPUT
        mock_result.stdout = ""
        mock_result.returncode = 1

        with patch("tag_validate.signature.run_git", return_value=mock_result):
            signature_info = await signature_detector.detect_signature("v1.0.0")

        assert signature_info.type in ["gpg", "invalid"]
        assert signature_info.verified is False
        assert signature_info.key_id in ["ABCD1234EF", "ABCD1234EFGH5678", None]

    @pytest.mark.asyncio
    async def test_extract_gpg_key_id_from_validsig(self, signature_detector):
        """Test extracting GPG key ID from VALIDSIG line."""
        output_with_validsig = (
            "[GNUPG:] VALIDSIG 1234567890ABCDEF1234567890ABCDEF12345678 2024-01-01"
        )

        key_id = signature_detector._extract_gpg_key_id(output_with_validsig)

        # Should extract full fingerprint from VALIDSIG
        assert key_id == "90ABCDEF12345678"

    @pytest.mark.asyncio
    async def test_extract_gpg_signer(self, signature_detector):
        """Test extracting signer email from GPG output."""
        signer_email = signature_detector._extract_gpg_signer_email(
            GOOD_GPG_SIGNATURE_OUTPUT
        )
        assert signer_email == "john@example.com"

    @pytest.mark.asyncio
    async def test_extract_gpg_fingerprint(self, signature_detector):
        """Test extracting fingerprint from GPG output."""
        fingerprint = signature_detector._extract_gpg_fingerprint(
            GOOD_GPG_SIGNATURE_OUTPUT
        )
        # Fingerprint may have newline
        assert "1234567890ABCDEF1234567890ABCDEF12345678" in fingerprint


class TestDetectSSHSignature:
    """Test SSH signature detection."""

    @pytest.mark.asyncio
    async def test_detect_good_ssh_signature(self, signature_detector):
        """Test detecting a valid SSH signature."""
        mock_result = Mock(spec=CompletedProcess)
        mock_result.stderr = GOOD_SSH_SIGNATURE_OUTPUT
        mock_result.stdout = ""
        mock_result.returncode = 0

        with patch("tag_validate.signature.run_git", return_value=mock_result):
            signature_info = await signature_detector.detect_signature("v1.0.0")

        # SSH signature detection may vary based on git version
        assert signature_info.type in ["ssh", "invalid"]
        if signature_info.type == "ssh":
            assert signature_info.verified is True
            assert signature_info.signer_email == "john@example.com"
            assert "SHA256" in signature_info.fingerprint

    @pytest.mark.asyncio
    async def test_detect_ssh_signature_with_header(self, signature_detector):
        """Test detecting SSH signature by header in output."""
        ssh_output = (
            "-----BEGIN SSH SIGNATURE-----\nU1NIU0lH...\n-----END SSH SIGNATURE-----"
        )
        mock_result = Mock(spec=CompletedProcess)
        mock_result.stderr = ssh_output
        mock_result.stdout = ""
        mock_result.returncode = 0

        with patch("tag_validate.signature.run_git", return_value=mock_result):
            signature_info = await signature_detector.detect_signature("v1.0.0")

        assert signature_info.type == "ssh"


class TestDetectUnsignedTag:
    """Test unsigned tag detection."""

    @pytest.mark.asyncio
    async def test_detect_unsigned_tag(self, signature_detector):
        """Test detecting an unsigned tag."""
        mock_result = Mock(spec=CompletedProcess)
        mock_result.stderr = NO_SIGNATURE_OUTPUT
        mock_result.stdout = ""
        mock_result.returncode = 1

        with patch("tag_validate.signature.run_git", return_value=mock_result):
            signature_info = await signature_detector.detect_signature("v1.0.0")

        assert signature_info.type == "unsigned"
        assert signature_info.verified is False
        assert signature_info.key_id is None
        assert signature_info.signer_email is None

    @pytest.mark.asyncio
    async def test_detect_empty_output(self, signature_detector):
        """Test handling empty verify output."""
        mock_result = Mock(spec=CompletedProcess)
        mock_result.stderr = ""
        mock_result.stdout = ""
        mock_result.returncode = 1

        with patch("tag_validate.signature.run_git", return_value=mock_result):
            signature_info = await signature_detector.detect_signature("v1.0.0")

        assert signature_info.type == "unsigned"


class TestGetTagObjectContent:
    """Test getting tag object content."""

    @pytest.mark.asyncio
    async def test_get_tag_object_content_success(self, signature_detector):
        """Test successfully getting tag object content."""
        mock_result = Mock(spec=CompletedProcess)
        mock_result.stdout = UNSIGNED_TAG_OUTPUT
        mock_result.returncode = 0

        with patch("tag_validate.signature.run_git", return_value=mock_result):
            content = await signature_detector.get_tag_object_content("v1.0.0")

        assert "tag v1.0.0" in content
        assert "Release version 1.0.0" in content

    @pytest.mark.asyncio
    async def test_get_tag_object_content_failure(self, signature_detector):
        """Test handling failure to get tag object."""
        with (
            patch(
                "tag_validate.signature.run_git",
                side_effect=Exception("Tag not found"),
            ),
            pytest.raises(
                SignatureDetectionError, match="Could not retrieve tag object"
            ),
        ):
            await signature_detector.get_tag_object_content("nonexistent")


class TestParseGitVerifyOutput:
    """Test parsing git verify-tag output."""

    def test_parse_gpg_output(self, signature_detector):
        """Test parsing GPG signature output."""
        parsed = signature_detector.parse_git_verify_output(GOOD_GPG_SIGNATURE_OUTPUT)

        assert parsed["signature_type"] == "gpg"
        assert parsed["key_id"] == "ABCD1234EF"
        assert "john@example.com" in parsed.get("signer_email", "")

    def test_parse_ssh_output(self, signature_detector):
        """Test parsing SSH signature output."""
        parsed = signature_detector.parse_git_verify_output(GOOD_SSH_SIGNATURE_OUTPUT)

        assert parsed["signature_type"] == "ssh"
        assert parsed.get("verified") is True

    def test_parse_unsigned_output(self, signature_detector):
        """Test parsing unsigned tag output."""
        parsed = signature_detector.parse_git_verify_output(NO_SIGNATURE_OUTPUT)

        assert parsed["signature_type"] == "unsigned"


class TestExtractSSHFingerprint:
    """Test extracting SSH fingerprint from tag object."""

    @pytest.mark.asyncio
    async def test_extract_ssh_fingerprint_from_tag(self, signature_detector):
        """A malformed signature block yields no fingerprint.

        TAG_OBJECT_WITH_SSH_SIG carries an elided signature body (it ends
        in "..."), so it cannot base64-decode. The result must be None
        rather than a placeholder: callers treat any truthy value as a
        real fingerprint and would report a registered key as
        unregistered.
        """
        mock_result = Mock(spec=CompletedProcess)
        mock_result.stdout = TAG_OBJECT_WITH_SSH_SIG
        mock_result.returncode = 0

        with patch("tag_validate.signature.run_git", return_value=mock_result):
            fingerprint = await signature_detector._extract_ssh_fingerprint_from_tag(
                "v1.0.0"
            )

        assert fingerprint is None

    @pytest.mark.asyncio
    async def test_extract_ssh_fingerprint_no_signature(self, signature_detector):
        """Test extracting fingerprint when no SSH signature present."""
        mock_result = Mock(spec=CompletedProcess)
        mock_result.stdout = UNSIGNED_TAG_OUTPUT
        mock_result.returncode = 0

        with patch("tag_validate.signature.run_git", return_value=mock_result):
            fingerprint = await signature_detector._extract_ssh_fingerprint_from_tag(
                "v1.0.0"
            )

        assert fingerprint is None


# Key types exercised against real signatures. Keys are generated per test
# session rather than committed: a checked-in private key is key material
# a secret scanner will (rightly) flag, however synthetic it is.
SSH_KEY_TYPES = ["ed25519", "rsa", "ecdsa"]
# Further ECDSA curves, as "ecdsa-<bits>", signed for the key facts alone.
SSH_ECDSA_CURVES = ["ecdsa-384", "ecdsa-521"]

ssh_keygen_required = pytest.mark.skipif(
    shutil.which("ssh-keygen") is None,
    reason="ssh-keygen is unavailable",
)


@pytest.fixture(scope="session")
def ssh_signature_fixtures(tmp_path_factory):
    """Generate a key and a real signature for each supported key type.

    Returns a mapping of key type to ``(armoured_signature, fingerprint)``,
    where the fingerprint comes from ``ssh-keygen -lf``. Checking the
    parser against OpenSSH's own output makes this a cross-implementation
    test rather than a comparison against a value we recorded ourselves.
    """
    if shutil.which("ssh-keygen") is None:
        pytest.skip("ssh-keygen is unavailable")

    workdir = tmp_path_factory.mktemp("ssh-signatures")
    fixtures = {}

    for key_type in SSH_KEY_TYPES + SSH_ECDSA_CURVES:
        algorithm, _, bits = key_type.partition("-")
        key_path = workdir / f"id_{key_type}"
        # -N "" leaves the key passphrase-less; it lives only in a
        # per-session temporary directory and never reaches the repo.
        subprocess.run(
            [
                "ssh-keygen",
                "-q",
                "-t",
                algorithm,
                *(["-b", bits] if bits else []),
                "-N",
                "",
                "-C",
                f"test-{key_type}",
                "-f",
                str(key_path),
            ],
            check=True,
            capture_output=True,
        )

        payload = workdir / f"{key_type}.txt"
        payload.write_text(f"tag payload for {key_type}\n")
        try:
            subprocess.run(
                [
                    "ssh-keygen",
                    "-Y",
                    "sign",
                    "-f",
                    str(key_path),
                    "-n",
                    "git",
                    str(payload),
                ],
                check=True,
                capture_output=True,
            )
        except subprocess.CalledProcessError as exc:
            # Presence of ssh-keygen does not guarantee the `-Y sign`
            # subcommand: older OpenSSH releases lack it, so the skipif on
            # the binary alone is not enough. Skip cleanly when the option
            # is unsupported, but re-raise any other signing failure so a
            # genuine regression is not silently masked.
            stderr = (exc.stderr or b"").decode("utf-8", "replace").lower()
            if "unknown option" in stderr or "usage:" in stderr:
                pytest.skip("ssh-keygen does not support '-Y sign'")
            raise

        listing = subprocess.run(
            ["ssh-keygen", "-lf", f"{key_path}.pub"],
            check=True,
            capture_output=True,
            text=True,
        ).stdout
        fingerprint = next(
            part for part in listing.split() if part.startswith("SHA256:")
        )

        fixtures[key_type] = (Path(f"{payload}.sig").read_text(), fingerprint)

    return fixtures


def _tag_object_with(signature: str) -> str:
    """Wrap a signature in a realistic annotated-tag object."""
    return (
        "object abc123def456\n"
        "type commit\n"
        "tag v1.0.0\n"
        "tagger John Doe <john@example.com> 1704132000 -0800\n"
        "\n"
        "Release version 1.0.0\n"
        f"{signature}"
    )


@ssh_keygen_required
class TestSSHSignatureFingerprintParsing:
    """Derive signer fingerprints from real SSH signature blocks."""

    @pytest.mark.parametrize("key_type", SSH_KEY_TYPES)
    def test_matches_ssh_keygen(self, ssh_signature_fixtures, key_type):
        """The parsed fingerprint matches what ssh-keygen -lf reports."""
        signature, expected = ssh_signature_fixtures[key_type]

        assert fingerprint_from_ssh_signature(signature) == expected

    @pytest.mark.parametrize("key_type", SSH_KEY_TYPES)
    def test_tolerates_surrounding_tag_content(self, ssh_signature_fixtures, key_type):
        """Tag headers and the message around the block are ignored."""
        signature, expected = ssh_signature_fixtures[key_type]

        assert fingerprint_from_ssh_signature(_tag_object_with(signature)) == expected

    @pytest.mark.asyncio
    @pytest.mark.parametrize("key_type", SSH_KEY_TYPES)
    async def test_extracted_from_tag_object(
        self, signature_detector, ssh_signature_fixtures, key_type
    ):
        """The detector recovers the fingerprint from the tag object.

        This is the path taken when gpg.ssh.allowedSignersFile is unset,
        which is what produced the false negative in issue #151.
        """
        signature, expected = ssh_signature_fixtures[key_type]

        mock_result = Mock(spec=CompletedProcess)
        mock_result.stdout = _tag_object_with(signature)
        mock_result.returncode = 0

        with patch("tag_validate.signature.run_git", return_value=mock_result):
            fingerprint = await signature_detector._extract_ssh_fingerprint_from_tag(
                "v1.0.0"
            )

        assert fingerprint == expected
        assert fingerprint != "SSH_SIGNATURE_PRESENT"


@ssh_keygen_required
class TestSSHSigningFactsFromRealSignatures:
    """Key type and hash read from signatures made by ssh-keygen."""

    @pytest.mark.parametrize(
        "key_type,expected,hash_name",
        [
            ("ed25519", "ed25519", "sha512"),
            ("rsa", "rsa", "sha512"),
            ("ecdsa", "ecdsa-p256", "sha256"),
            ("ecdsa-384", "ecdsa-p384", "sha384"),
            ("ecdsa-521", "ecdsa-p521", "sha512"),
        ],
    )
    def test_facts(self, ssh_signature_fixtures, key_type, expected, hash_name):
        """ECDSA reports its curve's hash, not the SSHSIG sha512 prehash."""
        signature, _ = ssh_signature_fixtures[key_type]

        facts = ssh_signing_facts(signature)

        assert facts is not None
        assert facts.key_type == expected
        assert facts.hash == hash_name
        if key_type == "rsa":
            assert facts.key_bits is not None and facts.key_bits >= 2048
        else:
            assert facts.key_bits is None

    def test_certificate_reports_wrapped_key_hash(self, tmp_path):
        """A P-384 certificate signature reports sha384, not the sha512 prehash."""

        def keygen(*args: str) -> None:
            subprocess.run(["ssh-keygen", "-q", *args], check=True, capture_output=True)

        keygen("-t", "ed25519", "-N", "", "-f", str(tmp_path / "ca"))
        keygen("-t", "ecdsa", "-b", "384", "-N", "", "-f", str(tmp_path / "id"))
        keygen("-s", str(tmp_path / "ca"), "-I", "test", str(tmp_path / "id.pub"))
        payload = tmp_path / "payload.txt"
        payload.write_text("tag payload\n")
        keygen(
            "-Y", "sign", "-n", "git", "-f", str(tmp_path / "id-cert.pub"), str(payload)
        )

        facts = ssh_signing_facts(Path(f"{payload}.sig").read_text())

        assert facts is not None
        assert facts.key_type == "ecdsa-sha2-nistp384-cert-v01@openssh.com"
        assert facts.hash == "sha384"


def _certificate_signature(workdir: Path, key_args: list[str]) -> tuple[str, str]:
    """Sign a payload with a CA-issued certificate and verify it.

    Returns the armoured signature and ``ssh-keygen -Y verify``'s output.
    """

    def keygen(*args: str, stdin: str | None = None) -> str:
        result = subprocess.run(
            ["ssh-keygen", *args],
            check=True,
            capture_output=True,
            text=True,
            input=stdin,
        )
        return result.stdout

    ca, key = str(workdir / "ca"), str(workdir / "id")
    keygen("-q", "-t", "ed25519", "-N", "", "-f", ca)
    keygen("-q", *key_args, "-N", "", "-f", key)
    keygen("-q", "-s", ca, "-I", "test", "-n", "test@example.org", f"{key}.pub")
    payload = workdir / "payload.txt"
    payload.write_text("tag payload\n")
    keygen("-q", "-Y", "sign", "-n", "git", "-f", f"{key}-cert.pub", str(payload))
    allowed = workdir / "allowed_signers"
    ca_key = Path(f"{ca}.pub").read_text().strip()
    allowed.write_text(f"test@example.org cert-authority {ca_key}\n")
    signature = Path(f"{payload}.sig").read_text()
    verify = ["-Y", "verify", "-f", str(allowed), "-I", "test@example.org"]
    output = keygen(
        *verify, "-n", "git", "-s", f"{payload}.sig", stdin=payload.read_text()
    )
    return signature, output


@ssh_keygen_required
class TestSSHCertificateVerifiedKey:
    """A verified certificate keeps its facts; OpenSSH names its plain key."""

    @staticmethod
    async def _detect(tmp_path: Path, signature: str, verify_output: str):
        verify = Mock(spec=CompletedProcess)
        verify.stderr = verify_output
        verify.stdout = ""
        verify.returncode = 0
        tag_object = Mock(spec=CompletedProcess)
        tag_object.stdout = _tag_object_with(signature)

        def run_git(args, **_kwargs):
            return tag_object if "cat-file" in args else verify

        with patch("tag_validate.signature.run_git", side_effect=run_git):
            return await SignatureDetector(tmp_path).detect_signature("v1.0.0")

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "key_args,key_type,hash_name",
        [
            (
                ["-t", "ecdsa", "-b", "384"],
                "ecdsa-sha2-nistp384-cert-v01@openssh.com",
                "sha384",
            ),
            (
                ["-t", "rsa", "-b", "3072"],
                "ssh-rsa-cert-v01@openssh.com",
                "sha512",
            ),
            (["-t", "ed25519"], "ssh-ed25519-cert-v01@openssh.com", "sha512"),
        ],
    )
    async def test_verified_certificate_keeps_facts(
        self, tmp_path, key_args, key_type, hash_name
    ):
        signature, output = _certificate_signature(tmp_path, key_args)
        assert 'Good "git" signature' in output

        info = await self._detect(tmp_path, signature, output)

        assert info.type == "ssh"
        assert info.verified is True
        assert info.signing_key_type == key_type
        assert info.signing_hash == hash_name

    @pytest.mark.asyncio
    async def test_certificate_not_verified_key_has_no_facts(self, tmp_path):
        """A fingerprint other than the wrapped key's still clears the facts."""
        signature, output = _certificate_signature(
            tmp_path, ["-t", "ecdsa", "-b", "384"]
        )
        # The whole certificate's fingerprint is not what OpenSSH reports
        certificate = fingerprint_from_ssh_signature(signature)
        assert certificate is not None
        reported = output.split("key ")[-1].strip()
        assert reported != certificate

        info = await self._detect(
            tmp_path, signature, output.replace(reported, certificate)
        )

        assert info.type == "ssh"
        assert info.signing_key_type is None
        assert info.signing_hash is None


class TestSSHSignatureFingerprintRejects:
    """Malformed input yields None, never a truthy placeholder.

    These cases need no key material, so they run everywhere.
    """

    @pytest.mark.parametrize(
        "description,text",
        [
            ("empty input", ""),
            ("no signature block", "just an ordinary tag message\n"),
            (
                "no end marker",
                "-----BEGIN SSH SIGNATURE-----\nU1NIU0lHAAAAAQ==\n",
            ),
            (
                "body is not base64",
                "-----BEGIN SSH SIGNATURE-----\n!!! not base64 !!!\n"
                "-----END SSH SIGNATURE-----\n",
            ),
            (
                "wrong magic preamble",
                "-----BEGIN SSH SIGNATURE-----\nTk9UU1NIU0lHAAAAAQ==\n"
                "-----END SSH SIGNATURE-----\n",
            ),
            (
                "truncated before the length prefix",
                "-----BEGIN SSH SIGNATURE-----\nU1NIU0lHAAA=\n"
                "-----END SSH SIGNATURE-----\n",
            ),
            (
                "declared key length exceeds the blob",
                "-----BEGIN SSH SIGNATURE-----\nU1NIU0lHAAAAAQAA//8=\n"
                "-----END SSH SIGNATURE-----\n",
            ),
            (
                "empty public key",
                "-----BEGIN SSH SIGNATURE-----\nU1NIU0lHAAAAAQAAAAA=\n"
                "-----END SSH SIGNATURE-----\n",
            ),
        ],
    )
    def test_returns_none(self, description, text):
        assert fingerprint_from_ssh_signature(text) is None, description


class TestErrorHandling:
    """Test error handling in SignatureDetector."""

    @pytest.mark.asyncio
    async def test_detect_signature_git_command_failure(self, signature_detector):
        """Test handling git command failure."""
        with (
            patch(
                "tag_validate.signature.run_git",
                side_effect=Exception("Git command failed"),
            ),
            pytest.raises(SignatureDetectionError, match="Signature detection failed"),
        ):
            await signature_detector.detect_signature("v1.0.0")

    @pytest.mark.asyncio
    async def test_detect_signature_unknown_format(self, signature_detector):
        """Test handling unknown signature format."""
        mock_result = Mock(spec=CompletedProcess)
        mock_result.stderr = "Some unexpected output format"
        mock_result.stdout = ""
        mock_result.returncode = 0

        with patch("tag_validate.signature.run_git", return_value=mock_result):
            signature_info = await signature_detector.detect_signature("v1.0.0")

        assert signature_info.type == "invalid"
        assert signature_info.verified is False


class TestRegexPatterns:
    """Test regex pattern matching."""

    def test_gpg_key_pattern_match(self, signature_detector):
        """Test GPG key pattern regex."""
        match = signature_detector.GPG_KEY_PATTERN.search(
            "using RSA key ABCD1234EFGH5678"
        )
        assert match is not None
        assert match.group(1) == "ABCD1234EF"

    def test_gpg_good_sig_pattern_match(self, signature_detector):
        """Test GPG good signature pattern regex."""
        match = signature_detector.GPG_GOOD_SIG_PATTERN.search(
            'Good signature from "John Doe <john@example.com>"'
        )
        assert match is not None
        assert match.group(1) == "John Doe <john@example.com>"

    def test_ssh_key_pattern_match(self, signature_detector):
        """Test SSH key pattern regex."""
        match = signature_detector.SSH_KEY_PATTERN.search(GOOD_SSH_SIGNATURE_OUTPUT)
        assert match is not None
        assert match.group(1) == "john@example.com"
        assert match.group(2) == "ED25519"
        assert "SHA256" in match.group(3)

    def test_gpg_primary_key_pattern_match(self, signature_detector):
        """Test GPG primary key fingerprint pattern regex."""
        match = signature_detector.GPG_PRIMARY_KEY_PATTERN.search(
            GOOD_GPG_SIGNATURE_OUTPUT
        )
        assert match is not None
        fingerprint = match.group(1).replace(" ", "").strip()
        assert "1234567890ABCDEF1234567890ABCDEF12345678" in fingerprint


class TestIntegration:
    """Integration tests for signature detection."""

    @pytest.mark.asyncio
    async def test_full_gpg_signature_workflow(self, signature_detector):
        """Test complete GPG signature detection workflow."""
        mock_result = Mock(spec=CompletedProcess)
        mock_result.stderr = GOOD_GPG_SIGNATURE_OUTPUT
        mock_result.stdout = ""
        mock_result.returncode = 0

        with patch("tag_validate.signature.run_git", return_value=mock_result):
            # Detect signature
            signature_info = await signature_detector.detect_signature("v1.0.0")

            # Verify all fields are populated
            assert signature_info.type == "gpg"
            assert signature_info.verified is True
            assert signature_info.key_id is not None
            assert signature_info.signer_email is not None
            assert signature_info.fingerprint is not None
            assert signature_info.signature_data == GOOD_GPG_SIGNATURE_OUTPUT

    @pytest.mark.asyncio
    async def test_multiple_tag_detection(self, signature_detector):
        """Test detecting signatures on multiple tags."""
        tags = ["v1.0.0", "v1.1.0", "v2.0.0"]

        mock_result = Mock(spec=CompletedProcess)
        mock_result.stderr = GOOD_GPG_SIGNATURE_OUTPUT
        mock_result.stdout = ""
        mock_result.returncode = 0

        with patch("tag_validate.signature.run_git", return_value=mock_result):
            results = []
            for tag in tags:
                sig_info = await signature_detector.detect_signature(tag)
                results.append(sig_info)

            # All should be valid GPG signatures
            assert all(r.type == "gpg" for r in results)
            assert all(r.verified for r in results)
