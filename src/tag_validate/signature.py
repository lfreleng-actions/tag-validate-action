# SPDX-FileCopyrightText: 2025 Linux Foundation
# SPDX-License-Identifier: Apache-2.0

"""
Signature detection and parsing for Git tags.

This module provides functionality to detect, parse, and extract information
from GPG and SSH signatures on Git tags. It uses git commands via dependamerge's
git_ops module for secure execution.
"""

import logging
import os
import tempfile
from pathlib import Path

from dependamerge.git_ops import run_git

from .gpg_trust import (
    configured_gpg_program,
    git_run_directory,
    gpg_executable,
    temporary_keyring,
)
from .models import SignatureInfo
from .signature_gpg import GpgSignatureMixin
from .signature_ssh import (
    SshSignatureMixin,
    fingerprint_from_ssh_signature,
    verifies_openpgp,
)
from .signing_facts_gpg import gpg_signing_facts

__all__ = [
    "SignatureDetectionError",
    "SignatureDetector",
    "SignatureInfo",
    # Re-exported so callers and tests can reach the SSHSIG parser through
    # the public module rather than the sibling implementation module.
    "fingerprint_from_ssh_signature",
    "run_git",
]

logger = logging.getLogger(__name__)


class SignatureDetectionError(Exception):
    """Raised when signature detection fails."""

    pass


class SignatureDetector(GpgSignatureMixin, SshSignatureMixin):
    """
    Detects and parses cryptographic signatures on Git tags.

    This class provides methods to:
    - Detect signature type (GPG, SSH, or unsigned)
    - Extract GPG key IDs from verification output
    - Extract SSH public keys from tag objects
    - Parse git verify-tag output
    """

    def __init__(self, repo_path: str | Path):
        """
        Initialize the signature detector.

        Args:
            repo_path: Path to the Git repository (str or Path)
        """
        self.repo_path = Path(repo_path)
        if not self.repo_path.is_dir():
            raise ValueError(f"Repository path does not exist: {repo_path}")

    async def detect_signature(
        self,
        tag_name: str,
        *,
        trusted_gpg_keys: str | Path | None = None,
        permit_expired_key: bool = False,
    ) -> SignatureInfo:
        """
        Detect and parse the signature on a Git tag.

        This method:
        1. Runs git verify-tag to check signature validity
        2. Determines signature type (GPG, SSH, or none)
        3. Extracts relevant signature details
        4. Returns a structured SignatureInfo object

        Args:
            tag_name: Name of the tag to verify
            trusted_gpg_keys: File of public keys; when set, GPG
                signatures are verified against these keys only, in a
                temporary keyring, and the default keyring is not used
            permit_expired_key: Count a good signature made before its
                key expired as verified

        Returns:
            SignatureInfo object with signature details

        Raises:
            SignatureDetectionError: If signature detection fails
        """
        logger.debug(f"Detecting signature on tag: {tag_name}")

        try:
            if trusted_gpg_keys is None:
                return await self._detect_signature_with_home(
                    tag_name,
                    self._default_home() if permit_expired_key else None,
                    permit_expired_key,
                    "keyring",
                )
            with temporary_keyring(Path(trusted_gpg_keys)) as gnupg_home:
                return await self._detect_signature_with_home(
                    tag_name, gnupg_home, permit_expired_key, "supplied"
                )
        except Exception as e:
            logger.error(f"Failed to detect signature on tag {tag_name}: {e}")
            raise SignatureDetectionError(
                f"Signature detection failed for tag {tag_name}: {e}"
            ) from e

    async def detect_signature_with_key(
        self,
        tag_name: str,
        armored_key: str,
        *,
        permit_expired_key: bool = False,
    ) -> SignatureInfo:
        """Verify a tag against one armoured public key fetched from GitHub.

        The key is imported into a temporary keyring holding nothing
        else; the default keyring is neither read nor changed. The
        result reports ``key_source`` as ``github``.

        Raises:
            SignatureDetectionError: If the key cannot be used or
                verification fails to run
        """
        try:
            with tempfile.TemporaryDirectory(prefix="tag-validate-key-") as tmp:
                key_file = Path(tmp) / "key.asc"
                key_file.write_text(armored_key)
                with temporary_keyring(key_file) as gnupg_home:
                    return await self._detect_signature_with_home(
                        tag_name, gnupg_home, permit_expired_key, "github"
                    )
        except Exception as e:
            logger.error(f"Failed to verify tag {tag_name} against GitHub key: {e}")
            raise SignatureDetectionError(
                f"Signature verification against GitHub key failed for tag "
                f"{tag_name}: {e}"
            ) from e

    @staticmethod
    def _default_home() -> Path | None:
        """Return the caller's GNUPGHOME as an absolute path, if set.

        git runs gpg in the repository and the expiry lookup runs in the
        caller's directory, so a relative home would name two keyrings.
        """
        home = os.environ.get("GNUPGHOME")
        return Path(os.path.abspath(home)) if home else None

    async def _detect_signature_with_home(
        self,
        tag_name: str,
        gnupg_home: Path | None,
        permit_expired_key: bool,
        key_source: str,
    ) -> SignatureInfo:
        """Run git verify-tag against a GnuPG home and parse the result."""
        command = ["git"]
        run_dir = git_run_directory(self.repo_path)
        if gnupg_home is not None or permit_expired_key:
            # A configured gpg.program wrapper could read another keyring,
            # so supplied-key runs verify with the gpg that imported them,
            # and expired-key runs with the gpg that reads key expiry.
            gpg: str | None = gpg_executable()
            home = gnupg_home
        else:
            # Keyring runs keep the caller's gpg.program, or else the gpg on
            # an absolute PATH entry, resolved to one absolute path that git
            # and the key listing both run, against the same absolute home.
            # Git runs it for an OpenPGP signature alone, so SSH-signed and
            # unsigned tags need no GnuPG.
            gpg = None
            home = self._default_home()
            tag_object = await self._read_tag_object(tag_name)
            if tag_object is not None and verifies_openpgp(tag_object):
                gpg = configured_gpg_program(run_dir) or gpg_executable()
        if gpg is not None:
            command += ["-c", f"gpg.program={gpg}", "-c", f"gpg.openpgp.program={gpg}"]
        result = run_git(
            [*command, "verify-tag", "--raw", tag_name],
            cwd=self.repo_path,
            check=False,  # Don't raise on non-zero exit (unsigned tags)
            env_overrides=({"GNUPGHOME": str(home)} if home else None),
        )

        # Git writes signature info to stderr
        verify_output = result.stderr
        # GPG status lines carry the signer's user ID, so text matches on
        # the whole output apply only when GnuPG reported nothing.
        gpg_reported = bool(self._gpg_status_keywords(verify_output))

        # Check if tag has a signature
        if not verify_output or (
            not gpg_reported and "no signature found" in verify_output.lower()
        ):
            logger.debug(f"Tag {tag_name} is unsigned")
            return SignatureInfo(
                type="unsigned",
                verified=False,
            )

        # Check for SSH signature configuration error
        if (
            not gpg_reported
            and "gpg.ssh.allowedSignersFile needs to be configured" in verify_output
        ):
            logger.debug("SSH signature detected but allowedSignersFile not configured")
            # Still try to parse SSH signature from tag object
            return await self._parse_ssh_signature(
                tag_name, verify_output, result.returncode
            )

        gpg_info = await self._parse_gpg_output(
            tag_name, verify_output, gnupg_home, permit_expired_key
        )
        if gpg_info is not None:
            # Read while the home that verified the signature still exists,
            # running gpg where git ran it
            facts = gpg_signing_facts(verify_output, home, gpg, run_dir)
            sourced: SignatureInfo = gpg_info.model_copy(
                update={"key_source": key_source, **facts.as_update()}
            )
            return sourced

        tag_object = await self._read_tag_object(tag_name) if not gpg_reported else None
        if not gpg_reported and (
            self.SSH_SIG_HEADER in verify_output
            or "ssh signature" in verify_output.lower()
            or 'Good "git" signature' in verify_output
            or (tag_object is not None and self.SSH_SIG_HEADER in tag_object)
        ):
            # SSH signature
            return await self._parse_ssh_signature(
                tag_name, verify_output, result.returncode
            )

        # Unknown signature type
        logger.warning(f"Unknown signature type for tag {tag_name}")
        return SignatureInfo(
            type="invalid",
            verified=False,
            signature_data=verify_output,
        )

    async def get_tag_object_content(self, tag_name: str) -> str:
        """
        Get the raw content of a tag object.

        Args:
            tag_name: Name of the tag

        Returns:
            Raw tag object content

        Raises:
            SignatureDetectionError: If tag object cannot be retrieved
        """
        try:
            result = run_git(
                ["git", "cat-file", "tag", tag_name],
                cwd=self.repo_path,
                check=True,
            )
            return str(result.stdout)

        except Exception as e:
            logger.error(f"Failed to get tag object content: {e}")
            raise SignatureDetectionError(
                f"Could not retrieve tag object for {tag_name}: {e}"
            ) from e

    def parse_git_verify_output(self, output: str) -> dict[str, str | bool]:
        """
        Parse git verify-tag output into a structured dictionary.

        This is a utility method for extracting all available information
        from the verify output.

        Args:
            output: Raw output from git verify-tag

        Returns:
            Dictionary with parsed fields
        """
        parsed: dict[str, str | bool] = {
            "raw_output": output,
            "has_signature": "signature" in output.lower(),
            "is_valid": "GOODSIG" in output
            or "VALIDSIG" in output
            or 'Good "git" signature' in output,
            "signature_type": "unknown",
        }

        if (
            "GOODSIG" in output
            or "using RSA key" in output
            or "using DSA key" in output
            or "using ECDSA key" in output
            or "using EdDSA key" in output
        ):
            parsed["signature_type"] = "gpg"
        elif (
            self.SSH_SIG_HEADER in output
            or "ssh signature" in output.lower()
            or 'Good "git" signature' in output
        ):
            parsed["signature_type"] = "ssh"
            parsed["is_valid"] = bool(
                self.SSH_KEY_PATTERN.search(output)
                and "No principal matched." not in output
            )
        elif "no signature found" in output.lower():
            parsed["signature_type"] = "unsigned"

        # Extract additional fields
        if parsed["signature_type"] == "gpg":
            key_id = self._extract_gpg_key_id(output)
            email = self._extract_gpg_signer_email(output)
            fingerprint = self._extract_gpg_fingerprint(output)
            if key_id:
                parsed["key_id"] = key_id
            if email:
                parsed["signer_email"] = email
            if fingerprint:
                parsed["fingerprint"] = fingerprint
        elif parsed["signature_type"] == "ssh":
            # For SSH signatures, also set verified field
            parsed["verified"] = parsed["is_valid"]

        return parsed
