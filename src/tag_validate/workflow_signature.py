# SPDX-FileCopyrightText: 2026 Linux Foundation
# SPDX-License-Identifier: Apache-2.0

"""Signature detection and enforcement for the validation workflow.

Detects the signature carried by a tag and decides whether it satisfies
the configured signing requirements.
"""

import logging

from .gpg_trust import describe_key_state, normalize_fingerprint
from .models import SignatureInfo, TagInfo, ValidationResult
from .signing_policy import config_policy, policy_applies, policy_errors
from .workflow_context import WorkflowContext
from .workflow_types import _TagLocationRequest

logger = logging.getLogger(__name__)


class WorkflowSignatureMixin(WorkflowContext):
    """Signature detection behaviour for ValidationWorkflow."""

    async def _run_signature_step(
        self,
        result: ValidationResult,
        tag_name: str,
        tag_info: TagInfo,
        github: _TagLocationRequest | None = None,
    ) -> SignatureInfo | None:
        """Detect and validate the tag signature.

        Under ``require_github``, a GPG signature whose key the runner
        lacks is first verified against the signer's key on GitHub, so
        the requirements below judge the verified signature.

        Args:
            result: Validation result to update
            tag_name: Name of the tag being validated
            tag_info: Fetched tag information
            github: GitHub user, token and required owners (optional)

        Returns:
            The detected SignatureInfo when validation should continue, or
            None if the caller should stop (result already updated).
        """
        try:
            signature_info = await self._detect_signature(tag_name, tag_info)
            result.signature_info = signature_info

            if github is not None and self._needs_github_gpg_verification(
                signature_info
            ):
                verified = await self._verify_gpg_with_github(
                    result, tag_name, signature_info, tag_info, github
                )
                if verified is None:
                    result.is_valid = False
                    return None
                signature_info = verified
                result.signature_info = signature_info

            if github is not None and self._needs_github_ssh_verification(
                signature_info
            ):
                verified = await self._verify_ssh_with_github(
                    result, tag_name, signature_info, tag_info, github
                )
                if verified is None:
                    result.is_valid = False
                    return None
                signature_info = verified
                result.signature_info = signature_info

            if not self._check_signature_requirements(
                signature_info, result
            ) or not self._check_signing_policy(signature_info, result):
                result.is_valid = False
                return None
        except Exception as e:
            result.is_valid = False
            result.add_error(f"Signature detection failed: {e}")
            logger.error(f"Signature detection failed: {e}")
            return None
        return signature_info

    async def _detect_signature(
        self, tag_name: str, tag_info: TagInfo
    ) -> SignatureInfo:
        """Detect signature on a tag.

        Args:
            tag_name: Name of the tag
            tag_info: Tag information including tagger email

        Returns:
            SignatureInfo: Signature detection result

        Raises:
            Exception: If signature detection fails
        """
        logger.debug(f"Detecting signature: {tag_name}")
        signature_info = await self.detector.detect_signature(
            tag_name,
            trusted_gpg_keys=self.config.trusted_gpg_keys,
            permit_expired_key=self.config.permit_expired_key,
        )

        # For SSH signatures, use tagger email as fallback if signer_email is not set
        if (
            signature_info.type == "ssh"
            and not signature_info.signer_email
            and tag_info.tagger_email
        ):
            logger.debug(
                f"Using tagger email as signer email for SSH signature: {tag_info.tagger_email}"
            )
            signature_info = signature_info.model_copy(
                update={"signer_email": tag_info.tagger_email}
            )

        logger.debug(
            f"Signature detected: type={signature_info.type}, "
            f"verified={signature_info.verified}"
        )

        return signature_info

    def _check_signature_requirements(
        self,
        signature_info: SignatureInfo,
        result: ValidationResult,
    ) -> bool:
        """Check the fingerprint pin, the key state, then the signature
        type requirements.

        A failure caused by a revoked or expired key, an expired
        signature, or one made after its key expired names that state.

        Args:
            signature_info: Detected signature information
            result: Validation result to update

        Returns:
            bool: True if requirements are met
        """
        passed = (
            self._check_fingerprint_pin(signature_info, result)
            and self._check_gpg_trust_state(signature_info, result)
            and self._check_signature_type_requirements(signature_info, result)
        )
        state = describe_key_state(signature_info)
        if not passed and state:
            result.add_error(state)
        if signature_info.key_expired:
            result.add_warning(
                f"GPG signing key {signature_info.primary_fingerprint} expired "
                f"on {signature_info.key_expiry}; signature accepted by "
                "permit_expired_key"
            )
        return passed

    def _check_signing_policy(
        self,
        signature_info: SignatureInfo,
        result: ValidationResult,
    ) -> bool:
        """Judge an accepted signature's key type, RSA size and hash.

        Runs only when a signature is required and the tag carries one;
        each failed requirement adds its own error.
        """
        if not policy_applies(self.config, signature_info):
            return True
        errors = policy_errors(signature_info, config_policy(self.config))
        for error in errors:
            result.add_error(error)
            logger.warning(error)
        return not errors

    def _check_fingerprint_pin(
        self,
        signature_info: SignatureInfo,
        result: ValidationResult,
    ) -> bool:
        """Require a verified GPG signature from a pinned primary key.

        Fails closed: with fingerprints pinned, anything but a verified
        GPG signature fails, whatever the signature type requirements
        allow. The key ID of an unverified signature is never matched.
        """
        pinned = self.config.require_fingerprints
        if not pinned:
            return True
        if not (signature_info.type == "gpg" and signature_info.verified):
            result.add_error(
                "Tag must carry a verified GPG signature from a pinned key "
                f"(require_fingerprint); found signature type "
                f"'{signature_info.type}'"
            )
            return False
        primary = normalize_fingerprint(signature_info.primary_fingerprint or "")
        if primary and primary in {normalize_fingerprint(f) for f in pinned}:
            return True
        result.add_error(
            f"GPG signing key {primary or 'unknown'} does not match any "
            "pinned fingerprint (require_fingerprint)"
        )
        return False

    def _check_gpg_trust_state(
        self,
        signature_info: SignatureInfo,
        result: ValidationResult,
    ) -> bool:
        """Reject an invalid signature whenever a GPG trust option is set.

        A revoked or expired key, an expired signature, one made after
        its key expired, and a bad signature then fail even when no
        signature type is required. With no trust option set, the
        signature type requirements alone decide, as before.
        """
        config = self.config
        trust_active = bool(
            config.trusted_gpg_keys
            or config.require_fingerprints
            or config.permit_expired_key
        )
        if not trust_active or signature_info.type != "invalid":
            return True
        if not describe_key_state(signature_info):
            result.add_error("Tag signature is invalid or corrupted")
        logger.warning(f"Invalid signature: key_id={signature_info.key_id}")
        return False

    def _signature_type_allowed(self, signature_info: SignatureInfo) -> bool:
        """Whether the signature type is among the allowed types.

        A GPG signature verified against the signer's key on GitHub was
        unverifiable on the runner, so a caller allowing
        ``gpg-unverifiable`` still accepts it.
        """
        allowed = self.config.allowed_signature_types or []
        if signature_info.type in allowed:
            return True
        return (
            signature_info.type == "gpg"
            and signature_info.key_source == "github"
            and "gpg-unverifiable" in allowed
        )

    def _check_signature_type_requirements(
        self,
        signature_info: SignatureInfo,
        result: ValidationResult,
    ) -> bool:
        """Check if signature meets the signature type requirements.

        Args:
            signature_info: Detected signature information
            result: Validation result to update

        Returns:
            bool: True if requirements are met
        """
        # Check if specific signature types are allowed
        if self.config.allowed_signature_types:
            # Specific signature types were specified - check if current type is allowed
            if not self._signature_type_allowed(signature_info):
                result.add_error(
                    f"Tag signature type '{signature_info.type}' is not allowed. "
                    f"Allowed types: {', '.join(self.config.allowed_signature_types)}"
                )
                logger.warning(
                    f"Signature type '{signature_info.type}' not in allowed types: "
                    f"{self.config.allowed_signature_types}"
                )
                return False

            if signature_info.type in {"gpg", "ssh"} and not signature_info.verified:
                message = self._unverified_signature_error(signature_info.type)
                result.add_error(message)
                logger.warning(message)
                return False

            # Type is allowed - check for any hard errors
            if signature_info.type == "invalid":
                result.add_error("Tag signature is invalid or corrupted")
                logger.warning(f"Invalid signature: key_id={signature_info.key_id}")
                return False
            elif signature_info.type == "lightweight":
                result.add_error(
                    "Lightweight tags are not allowed when signing requirements are specified"
                )
                logger.warning("Lightweight tag when signature requirements specified")
                return False

        # Check if signature is required (legacy boolean mode)
        elif self.config.require_signed:
            # Signature states rejected when signing is required:
            # - unsigned/lightweight: nothing to verify
            # - gpg-unverifiable: key missing (security risk)
            # - invalid: corrupted or tampered signature
            # Any GPG or SSH signature that reaches this point must be
            # verified; signature info is shown in a dedicated section.
            rejections = {
                "unsigned": (
                    "Tag must be signed but is unsigned",
                    "Unsigned tag when signature is required",
                ),
                "lightweight": (
                    "Lightweight tags are not allowed when signing is required",
                    "Lightweight tag when signature is required",
                ),
                "gpg-unverifiable": (
                    "Tag has GPG signature but key is not available for verification",
                    f"GPG signature unverifiable: "
                    f"signer={signature_info.signer_email}, "
                    f"key_id={signature_info.key_id}",
                ),
                "invalid": (
                    "Tag signature is invalid or corrupted",
                    f"Invalid signature: key_id={signature_info.key_id}",
                ),
            }
            rejection = rejections.get(signature_info.type)
            if rejection:
                error_message, log_message = rejection
                result.add_error(error_message)
                logger.warning(log_message)
                return False

            if signature_info.type in {"gpg", "ssh"} and not signature_info.verified:
                message = self._unverified_signature_error(signature_info.type)
                result.add_error(message)
                logger.debug(
                    f"Signature present but not verified: type={signature_info.type}, "
                    f"signer={signature_info.signer_email}, key_id={signature_info.key_id}"
                )
                logger.warning(message)
                return False

        # Check if unsigned is explicitly required
        elif self.config.require_unsigned and signature_info.type != "unsigned":
            result.add_error("Tag must be unsigned but has a signature")
            logger.warning("Signed tag when unsigned is required")
            return False

        # Ambivalent - accept any signature state
        # Signature info is already shown in dedicated section
        return True

    @staticmethod
    def _unverified_signature_error(signature_type: str) -> str:
        """Explain why a present but unverified signature cannot satisfy a rule."""
        message = f"Tag has {signature_type.upper()} signature but it is not verified"
        if signature_type == "ssh":
            message += "; an allowed-signers file or require_github is needed"
        return message
