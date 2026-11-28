# SPDX-FileCopyrightText: 2026 Linux Foundation
# SPDX-License-Identifier: Apache-2.0

"""GPG verification against the signer's keys registered on GitHub.

A GPG signature whose key the runner does not hold is unverifiable, so
``require_github`` could not tell whether its key belongs to anyone.
With ``require_github`` (or ``require_owner``, which implies it) set
and no ``trusted_gpg_keys``, the signing key is looked up among the
GPG keys registered to the resolved account or accounts, and the tag
is verified against that key alone in a temporary keyring.
"""

import logging

from .gpg_trust import describe_key_state
from .models import (
    GPGKeyInfo,
    KeyVerificationResult,
    SignatureInfo,
    TagInfo,
    ValidationResult,
)
from .workflow_github import WorkflowGitHubMixin
from .workflow_types import _TagLocationRequest

logger = logging.getLogger(__name__)

GPG_LONG_KEY_ID_LENGTH = 16


class WorkflowGitHubGpgMixin(WorkflowGitHubMixin):
    """Verify unverifiable GPG signatures against keys on GitHub."""

    def _needs_github_gpg_verification(self, signature_info: SignatureInfo) -> bool:
        """Whether a signature is to be verified against keys on GitHub.

        Supplied keys stay the only keys consulted, so with
        ``trusted_gpg_keys`` set no key is fetched from GitHub.
        """
        return bool(
            self.config.require_github
            and signature_info.type == "gpg-unverifiable"
            and not self.config.trusted_gpg_keys
        )

    async def _verify_gpg_with_github(
        self,
        result: ValidationResult,
        tag_name: str,
        signature_info: SignatureInfo,
        tag_info: TagInfo,
        request: _TagLocationRequest,
    ) -> SignatureInfo | None:
        """Verify an unverifiable GPG signature against its GitHub key.

        Returns:
            The verified signature, reporting ``key_source`` ``github``,
            or None after recording why it failed in ``result``.
        """
        if not signature_info.key_id:
            return self._github_gpg_failure(result, "GPG key ID not found in signature")
        if not request.github_token:
            return self._github_gpg_failure(
                result,
                "GitHub token is required. Set GITHUB_TOKEN environment "
                "variable or pass --token",
            )

        key_id = signature_info.key_id.replace(" ", "").upper()[
            -GPG_LONG_KEY_ID_LENGTH:
        ]
        # The signature names no signer until it verifies, so the
        # account is resolved from the tagger, as for SSH signatures.
        # The type selects the GPG key registry; nothing is verified yet.
        lookup = signature_info.model_copy(
            update={
                "type": "gpg",
                "key_id": key_id,
                "signer_email": signature_info.signer_email or tag_info.tagger_email,
            }
        )
        candidates = await self._find_registered_gpg_keys(result, lookup, request)
        if candidates is None:
            return None

        problems: list[str] = []
        for owner, key_result in candidates:
            verified, problem = await self._verify_against_candidate(
                tag_name, key_id, owner, key_result
            )
            if verified is None:
                if problem and problem not in problems:
                    problems.append(problem)
                continue
            key = key_result.key_info
            primary_id = key.key_id if isinstance(key, GPGKeyInfo) else key_id
            if verified.signer_email:
                key_result.user_email = verified.signer_email
            result.key_verifications.append(key_result)
            result.add_info(
                f"GPG signature verified against key {primary_id} registered "
                f"to GitHub user @{key_result.username}"
            )
            return verified
        return self._github_gpg_failure(result, "; ".join(problems))

    async def _verify_against_candidate(
        self,
        tag_name: str,
        key_id: str,
        owner: str | None,
        key_result: KeyVerificationResult,
    ) -> tuple[SignatureInfo | None, str | None]:
        """Verify the tag against one registered key.

        Args:
            tag_name: Name of the tag being validated
            key_id: Long ID of the key that made the signature
            owner: Required owner that led to the key, or None
            key_result: Registration of the key on GitHub

        Returns:
            The verified signature and None, or None and why it failed.
        """
        key = key_result.key_info
        if not isinstance(key, GPGKeyInfo):
            return None, f"GPG signing key {key_id} not found on GitHub"
        registered = f"registered to GitHub user @{key_result.username}"
        if key.revoked:
            return None, f"GPG signing key {key_id} {registered} has been revoked"
        # A subkey match yields its primary key, so check the subkey too
        subkey = next(
            (s for s in key.subkeys if s.key_id.replace(" ", "").upper() == key_id),
            None,
        )
        if subkey is not None and subkey.revoked:
            return (
                None,
                f"GPG signing subkey {key_id} of key {key.key_id} {registered} "
                f"has been revoked",
            )
        if not key.raw_key:
            return (
                None,
                f"GitHub returned no public key for GPG signing key {key_id} "
                f"{registered}",
            )

        try:
            verified = await self.detector.detect_signature_with_key(
                tag_name,
                key.raw_key,
                permit_expired_key=self.config.permit_expired_key,
            )
        except Exception as e:
            return None, str(e)

        problem = self._github_verification_problem(verified, key, key_result)
        if problem:
            return None, problem
        if owner and "@" in owner:
            # As for a signature verified on the runner, an email owner
            # must be the signer's email, read from the verified key
            signer = verified.signer_email or ""
            if signer.lower() != owner.lower():
                return (
                    None,
                    f"GPG signer email {signer or '(none)'} does not match "
                    f"required owner {owner}",
                )
        return verified, None

    async def _find_registered_gpg_keys(
        self,
        result: ValidationResult,
        lookup: SignatureInfo,
        request: _TagLocationRequest,
    ) -> list[tuple[str | None, KeyVerificationResult]] | None:
        """Find the signing key among the resolved accounts' GitHub keys.

        The accounts are the required owners when set, otherwise the
        given GitHub user or the one the tagger's email maps to. An
        email owner is resolved to its account here; whether it is the
        signer's email is checked once the signature verifies.

        Returns:
            Each owner (None without required owners) whose account
            holds the key, with its registration, in order; or None
            after recording why none does in ``result``.
        """
        owners = request.require_owners
        if owners:
            try:
                matches = await self._match_owners_gpg_key(
                    lookup, request.github_token, owners
                )
            except Exception as e:
                return self._github_gpg_failure(
                    result, f"GitHub key verification failed: {e}"
                )
            if not matches:
                return self._github_gpg_failure(
                    result,
                    f"GPG signing key {lookup.key_id} not registered to any "
                    f"of the required owners: {', '.join(owners)}",
                )
            return matches

        user, enumerated = await self._detect_github_user(
            lookup, request.github_user, request.github_token
        )
        if not user:
            return self._github_gpg_failure(
                result,
                "GitHub key verification requested but no username "
                "provided or detected from tagger email",
            )
        try:
            key_result = await self._require_github_key(
                lookup, user, request.github_token, None
            )
        except Exception as e:
            return self._github_gpg_failure(
                result, f"GitHub key verification failed: {e}"
            )
        if not key_result.key_registered:
            return self._github_gpg_failure(
                result,
                f"GPG signing key {lookup.key_id} not registered to "
                f"GitHub user @{user}",
            )
        if enumerated:
            key_result.user_enumerated = True
        return [(None, key_result)]

    async def _match_owners_gpg_key(
        self,
        lookup: SignatureInfo,
        github_token: str | None,
        owners: list[str],
    ) -> list[tuple[str | None, KeyVerificationResult]]:
        """List the required owners whose account holds the signing key.

        Args:
            lookup: Signature naming the signing key
            github_token: GitHub API token (optional)
            owners: Required owners as GitHub usernames or email addresses

        Returns:
            Each matching owner with its key registration, in order.
        """
        # Resolve the client through the workflow module so that
        # tag_validate.workflow.GitHubKeysClient stays the patch seam
        from . import workflow

        matches: list[tuple[str | None, KeyVerificationResult]] = []
        async with workflow.GitHubKeysClient(token=github_token) as client:
            for owner in owners:
                try:
                    username: str | None = owner
                    if "@" in owner:
                        username = await client.lookup_username_by_email(owner)
                    if not username:
                        logger.debug(f"No GitHub account for owner {owner}")
                        continue
                    key_result = await self._verify_key_for_username(
                        client, lookup, username
                    )
                except Exception as e:
                    logger.debug(f"Could not verify owner {owner}: {e}")
                    continue
                if key_result.key_registered:
                    matches.append((owner, key_result))
        return matches

    @staticmethod
    def _github_verification_problem(
        verified: SignatureInfo,
        key: GPGKeyInfo,
        key_result: KeyVerificationResult,
    ) -> str | None:
        """Explain why the signature failed against the GitHub key, if it did."""
        registered = f"key {key.key_id} registered to @{key_result.username}"
        if verified.type != "gpg" or not verified.verified:
            state = describe_key_state(verified)
            if state:
                return state
            if verified.type == "gpg-unverifiable":
                return f"GPG signature could not be checked with {registered}"
            return f"GPG signature does not verify against {registered}"
        primary = (verified.primary_fingerprint or "").upper()
        if not primary.endswith(key.key_id.replace(" ", "").upper()):
            return f"GPG signature was not made by {registered}"
        return None

    @staticmethod
    def _github_gpg_failure(result: ValidationResult, message: str) -> None:
        """Record a failed GitHub GPG verification."""
        result.is_valid = False
        result.add_error(message)
        logger.error(message)
        return None
