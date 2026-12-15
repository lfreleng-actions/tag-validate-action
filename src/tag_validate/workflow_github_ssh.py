# SPDX-FileCopyrightText: 2026 GitHub Copilot
# SPDX-License-Identifier: Apache-2.0

"""Verify unverified SSH signatures against GitHub signing keys."""

import logging
import tempfile
from pathlib import Path

from .github_keys_parsers import calculate_ssh_fingerprint
from .models import (
    KeyVerificationResult,
    SignatureInfo,
    SSHKeyInfo,
    TagInfo,
    ValidationResult,
)
from .signature import fingerprint_from_ssh_signature
from .workflow_context import WorkflowContext
from .workflow_types import _TagLocationRequest

logger = logging.getLogger(__name__)


class WorkflowGitHubSshMixin(WorkflowContext):
    """Verify an SSH signature with the key registered on GitHub."""

    def _needs_github_ssh_verification(self, signature_info: SignatureInfo) -> bool:
        """Whether an unverified SSH signature needs GitHub verification."""
        return bool(
            self.config.require_github
            and signature_info.type == "ssh"
            and not signature_info.verified
        )

    async def _verify_ssh_with_github(
        self,
        result: ValidationResult,
        tag_name: str,
        signature_info: SignatureInfo,
        tag_info: TagInfo,
        request: _TagLocationRequest,
    ) -> SignatureInfo | None:
        """Verify the embedded SSH key against a resolved GitHub account."""
        tag_object = await self.detector._read_tag_object(tag_name)
        fingerprint = (
            fingerprint_from_ssh_signature(tag_object, plain=True)
            if tag_object
            else None
        )
        if not fingerprint:
            return self._github_ssh_failure(
                result, "SSH key fingerprint not found in tag signature"
            )
        if not request.github_token:
            return self._github_ssh_failure(
                result,
                "GitHub token is required. Set GITHUB_TOKEN environment "
                "variable or pass --token",
            )

        lookup = signature_info.model_copy(
            update={
                "fingerprint": fingerprint,
                "signer_email": signature_info.signer_email or tag_info.tagger_email,
            }
        )
        candidates = await self._find_registered_ssh_keys(result, lookup, request)
        if candidates is None:
            return None

        problems: list[str] = []
        for key_result in candidates:
            verified, problem = await self._verify_ssh_against_candidate(
                tag_name, fingerprint, key_result
            )
            if verified is None:
                if problem and problem not in problems:
                    problems.append(problem)
                continue
            verified_signature: SignatureInfo = verified.model_copy(
                update={
                    "verified": True,
                    "key_source": "github",
                    "signer_email": lookup.signer_email,
                }
            )
            if verified_signature.signer_email:
                key_result.user_email = verified_signature.signer_email
            result.key_verifications.append(key_result)
            result.add_info(
                f"SSH signature verified against key {fingerprint} registered "
                f"to GitHub user @{key_result.username}"
            )
            return verified_signature
        return self._github_ssh_failure(result, "; ".join(problems))

    async def _find_registered_ssh_keys(
        self,
        result: ValidationResult,
        lookup: SignatureInfo,
        request: _TagLocationRequest,
    ) -> list[KeyVerificationResult] | None:
        """Find the embedded key among the resolved account's signing keys."""
        from . import workflow

        owners = request.require_owners
        if owners:
            try:
                async with workflow.GitHubKeysClient(
                    token=request.github_token
                ) as client:
                    matches = [
                        match
                        for owner in owners
                        if (match := await self._match_owner_key(client, lookup, owner))
                        is not None
                    ]
            except Exception as e:
                self._github_ssh_failure(
                    result, f"GitHub SSH key verification failed: {e}"
                )
                return None
            if not matches:
                self._github_ssh_failure(
                    result,
                    f"SSH signing key {lookup.fingerprint} not registered to "
                    f"any of the required owners: {', '.join(owners)}",
                )
                return None
            return matches

        user, enumerated = await self._detect_github_user(
            lookup, request.github_user, request.github_token
        )
        if not user:
            self._github_ssh_failure(
                result,
                "GitHub key verification requested but no username "
                "provided or detected from tagger email",
            )
            return None
        try:
            async with workflow.GitHubKeysClient(token=request.github_token) as client:
                key_result = await self._verify_key_for_username(client, lookup, user)
        except Exception as e:
            self._github_ssh_failure(result, f"GitHub SSH key verification failed: {e}")
            return None
        if not key_result.key_registered:
            self._github_ssh_failure(
                result,
                f"SSH signing key {lookup.fingerprint} not registered to "
                f"GitHub user @{user}",
            )
            return None
        if enumerated:
            key_result.user_enumerated = True
        return [key_result]

    async def _verify_ssh_against_candidate(
        self,
        tag_name: str,
        fingerprint: str,
        key_result: KeyVerificationResult,
    ) -> tuple[SignatureInfo | None, str | None]:
        """Verify the tag using only the registered key as an allowed signer."""
        key = key_result.key_info
        registered = f"registered to GitHub user @{key_result.username}"
        if not isinstance(key, SSHKeyInfo):
            return None, f"SSH signing key {fingerprint} not found on GitHub"

        registered_fingerprint = calculate_ssh_fingerprint(key.key, logger)
        if not registered_fingerprint or registered_fingerprint != fingerprint:
            return (
                None,
                f"SSH key {fingerprint} {registered} does not match the "
                "registered public key",
            )
        key_fields = key.key.split()
        if len(key_fields) < 2:
            return (
                None,
                f"GitHub returned an invalid SSH key {fingerprint} {registered}",
            )

        with tempfile.TemporaryDirectory(prefix="tag-validate-ssh-") as directory:
            allowed_signers = Path(directory) / "allowed_signers"
            allowed_signers.write_text(
                f'* namespaces="git" {key_fields[0]} {key_fields[1]}\n'
            )
            from . import signature

            try:
                verify_result = signature.run_git(
                    [
                        "git",
                        "-c",
                        f"gpg.ssh.allowedSignersFile={allowed_signers}",
                        "verify-tag",
                        tag_name,
                    ],
                    cwd=self.repo_path,
                    check=False,
                )
            except Exception as e:
                return (
                    None,
                    f"SSH signature verification failed with key {fingerprint} "
                    f"{registered}: {e}",
                )

            verify_output = (
                verify_result.stderr if isinstance(verify_result.stderr, str) else ""
            )
            match = self.detector.SSH_KEY_PATTERN.search(verify_output)
            if (
                verify_result.returncode != 0
                or not match
                or "No principal matched." in verify_output
            ):
                logger.debug(
                    f"GitHub SSH verification output for {fingerprint}: "
                    f"{verify_output.strip()}"
                )
                return (
                    None,
                    f"SSH signature does not verify with key {fingerprint} "
                    f"{registered}",
                )
            if match.group(3) != registered_fingerprint:
                return (
                    None,
                    f"SSH signature reports key {match.group(3)} instead of "
                    f"registered key {registered_fingerprint} {registered}",
                )
            verified = await self.detector._parse_ssh_signature(
                tag_name, verify_output, verify_result.returncode
            )
            if not verified.verified:
                return (
                    None,
                    f"SSH signature does not verify with key {fingerprint} "
                    f"{registered}",
                )
            return verified, None

    @staticmethod
    def _github_ssh_failure(result: ValidationResult, message: str) -> None:
        """Record a failed GitHub SSH verification."""
        result.is_valid = False
        result.add_error(message)
        logger.error(message)
        return None
