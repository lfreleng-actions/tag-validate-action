# SPDX-FileCopyrightText: 2026 Linux Foundation
# SPDX-License-Identifier: Apache-2.0

"""Tests for the signing-key policy: parsing, judging and enforcement."""

import base64
import json
import re
import struct
from pathlib import Path
from typing import Literal
from unittest.mock import patch

import pytest
from typer.testing import CliRunner

from tag_validate.cli import app
from tag_validate.cli_verify_policy import parse_signing_policy
from tag_validate.models import SignatureInfo, TagInfo, ValidationConfig
from tag_validate.signature_ssh import ssh_signing_facts
from tag_validate.signing_policy import (
    SigningPolicy,
    SigningPolicyError,
    parse_hashes,
    parse_key_types,
    parse_rsa_bits,
    policy_applies,
    policy_errors,
)
from tag_validate.workflow import ValidationWorkflow

DEFAULT = SigningPolicy(["rsa", "ecdsa-p384", "ecdsa-p521"], 3072, ["sha384", "sha512"])
EXIT_INVALID_INPUT = 3
SSH_KEYS = Path(__file__).parent / "example-keys" / "ssh"


def strip_ansi_codes(text: str) -> str:
    """Remove Rich terminal styling before parsing CLI JSON."""
    return re.sub(r"\x1b\[[0-9;]*m", "", text)


def _signature(
    key_type: str | None,
    bits: int | None = None,
    hash_name: str | None = "sha512",
    sig_type: Literal["gpg", "ssh", "gpg-unverifiable"] = "gpg",
) -> SignatureInfo:
    return SignatureInfo(
        type=sig_type,
        verified=sig_type != "gpg-unverifiable",
        signing_key_type=key_type,
        signing_key_bits=bits,
        signing_hash=hash_name,
    )


class TestParsing:
    """Inputs are case-insensitive lists of known names, or ``any``."""

    def test_names_ignore_case_and_spacing(self):
        assert parse_key_types(" RSA , ecdsa-P384,rsa") == ["rsa", "ecdsa-p384"]
        assert parse_hashes("SHA512") == ["sha512"]

    def test_reserved_mldsa_names_warn_once(self, capsys):
        policy = parse_signing_policy(
            "false", "mldsa-44,mldsa-87,mldsa-65", "", "", False
        )

        assert policy.key_types == ["mldsa-44", "mldsa-87", "mldsa-65"]
        warning = capsys.readouterr().err
        assert warning.count("::warning::") == 1
        assert "mldsa-44, mldsa-65, mldsa-87" in warning
        assert "match no signature" in warning

    @pytest.mark.parametrize("value", ["any", " ANY "])
    def test_any_disables(self, value):
        assert parse_key_types(value) is None
        assert parse_hashes(value) is None

    @pytest.mark.parametrize("value", ["", " , ", "any,rsa", "rsa,ecdsa", "md5"])
    def test_refuses_unknown_names(self, value):
        with pytest.raises(SigningPolicyError):
            parse_key_types(value)
        with pytest.raises(SigningPolicyError):
            parse_hashes(value)

    def test_rsa_bits(self):
        assert parse_rsa_bits(" 4096 ") == 4096
        assert parse_rsa_bits("0") == 0

    @pytest.mark.parametrize("value", ["", "3072.0", "-1", "3k", "٣٠٧٢"])
    def test_refuses_malformed_rsa_bits(self, value):
        with pytest.raises(SigningPolicyError):
            parse_rsa_bits(value)

    def test_cnsa_preset_fills_only_unset_requirements(self):
        preset = parse_signing_policy("true", "", "", "", False)
        assert preset == DEFAULT._replace(
            key_types_from_preset=True,
            rsa_bits_from_preset=True,
            hashes_from_preset=True,
        )

        overridden = parse_signing_policy("true", "rsa,ecdsa-p256", "0", "any", False)
        assert overridden == SigningPolicy(["rsa", "ecdsa-p256"], 0, None)

    def test_policy_is_off_when_unset_or_false(self):
        assert parse_signing_policy(None, None, None, None, False) == SigningPolicy(
            None, 0, None
        )
        assert parse_signing_policy("FALSE", None, None, None, False) == SigningPolicy(
            None, 0, None
        )


class TestDefaults:
    """The defaults meet the CNSA 1.0 interim suite."""

    @pytest.mark.parametrize(
        "key_type,bits,hash_name",
        [
            ("rsa", 3072, "sha384"),
            ("rsa", 4096, "sha512"),
            ("ecdsa-p384", None, "sha384"),
            ("ecdsa-p521", None, "sha512"),
        ],
    )
    def test_accepts(self, key_type, bits, hash_name):
        assert policy_errors(_signature(key_type, bits, hash_name), DEFAULT) == []

    @pytest.mark.parametrize(
        "key_type,bits,hash_name,message",
        [
            (
                "rsa",
                2048,
                "sha512",
                "Tag signing key is rsa with 2048 bits; "
                "require_rsa_bits needs at least 3072",
            ),
            (
                "dsa",
                None,
                "sha512",
                "Tag signing key is dsa; require_key_type allows "
                "rsa, ecdsa-p384, ecdsa-p521",
            ),
            (
                "ecdsa-p256",
                None,
                "sha512",
                "Tag signing key is ecdsa-p256; require_key_type allows "
                "rsa, ecdsa-p384, ecdsa-p521",
            ),
            (
                "mldsa-87",
                None,
                "sha512",
                "Tag signing key is mldsa-87; require_key_type allows "
                "rsa, ecdsa-p384, ecdsa-p521",
            ),
            ("ed25519", None, "sha512", "Tag signing key is ed25519;"),
            (
                "rsa",
                4096,
                "sha256",
                "Tag signature hash is sha256; require_hash allows sha384, sha512",
            ),
        ],
    )
    def test_refuses(self, key_type, bits, hash_name, message):
        errors = policy_errors(_signature(key_type, bits, hash_name), DEFAULT)

        assert len(errors) == 1
        assert errors[0].startswith(message)


class TestSwitches:
    """``any`` or ``0`` switches each check off on its own."""

    def test_any_key_type(self):
        policy = DEFAULT._replace(key_types=None)
        assert policy_errors(_signature("ed25519"), policy) == []
        assert policy_errors(_signature("rsa", 2048), policy) != []

    def test_zero_rsa_bits(self):
        policy = DEFAULT._replace(rsa_bits=0)
        assert policy_errors(_signature("rsa", 2048), policy) == []
        assert policy_errors(_signature("rsa", None), policy) == []

    def test_any_hash(self):
        policy = DEFAULT._replace(hashes=None)
        assert policy_errors(_signature("rsa", 4096, "sha1"), policy) == []
        assert policy_errors(_signature("rsa", 4096, None), policy) == []


class TestUnknownFacts:
    """A fact a requirement in force needs, but which is unknown, fails."""

    def test_unknown_rsa_size(self):
        errors = policy_errors(_signature("rsa", None), DEFAULT)

        assert errors == [
            "Tag signing key size could not be determined; require_rsa_bits "
            "needs an RSA key of at least 3072 bits"
        ]

    def test_unknown_curve(self):
        errors = policy_errors(_signature("ecdsa"), DEFAULT)

        assert len(errors) == 1
        assert errors[0].startswith("Tag signing key is ecdsa on an unknown curve;")

    def test_unknown_key_type_and_hash(self):
        errors = policy_errors(_signature(None, None, None), DEFAULT)

        assert len(errors) == 3

    @pytest.mark.parametrize(
        "signature,policy,expected",
        [
            (
                _signature("rsa", 4096, "sha512", "ssh").model_copy(
                    update={"verified": False}
                ),
                DEFAULT,
                "The signing key of an unverified SSH signature cannot be "
                "confirmed; an allowed-signers file is needed",
            ),
            (
                _signature("rsa", 4096, "sha512", "gpg-unverifiable"),
                SigningPolicy(None, 0, ["sha512"]),
                "The signing key of an unverified signature cannot be "
                "confirmed because the GPG key was not available to verify "
                "or measure",
            ),
        ],
    )
    def test_unverified_signatures_fail_active_policy(
        self, signature, policy, expected
    ):
        assert policy_errors(signature, policy) == [expected]

    def test_unverifiable_gpg_passes_with_checks_off(self):
        policy = SigningPolicy(None, 0, None)
        signature = _signature("ecdsa", sig_type="gpg-unverifiable")

        assert policy_errors(signature, policy) == []

    def test_unverified_ssh_passes_with_checks_off(self):
        signature = _signature("rsa", 4096, "sha512", "ssh").model_copy(
            update={"verified": False}
        )

        assert policy_errors(signature, SigningPolicy(None, 0, None)) == []

    def test_unrecognised_ssh_key_type_fails_rsa_size(self):
        """An SSH key type not known as non-RSA cannot skip the size check."""
        policy = DEFAULT._replace(key_types=None)
        signature = _signature("ssh-rsa-cert-v01@openssh.com", sig_type="ssh")

        assert policy_errors(signature, policy) == [
            "Tag signing key is ssh-rsa-cert-v01@openssh.com, which may hold an "
            "RSA key, and its size could not be determined; require_rsa_bits "
            "needs an RSA key of at least 3072 bits"
        ]
        assert policy_errors(signature, policy._replace(rsa_bits=0)) == []

    @pytest.mark.parametrize("key_type", ["brainpoolp384r1", "ecdsa", "eddsa"])
    def test_gpg_curve_name_is_not_rsa(self, key_type):
        """A GPG key named by its curve or algorithm is known to be non-RSA."""
        policy = DEFAULT._replace(key_types=None)

        assert policy_errors(_signature(key_type), policy) == []


class TestSshEcdsaHash:
    """An SSH ECDSA signature is judged on its curve's hash."""

    def test_p384_fails_sha512_requirement(self):
        public_key = base64.b64decode(
            (SSH_KEYS / "test_ecdsa_384.pub").read_text().split()[1]
        )
        signature_blob = b"".join(
            struct.pack(">I", len(part)) + part
            for part in (b"ecdsa-sha2-nistp384", b"\x00" * 16)
        )
        blob = (
            b"SSHSIG"
            + struct.pack(">I", 1)
            + b"".join(
                struct.pack(">I", len(part)) + part
                for part in (public_key, b"git", b"", b"sha512", signature_blob)
            )
        )
        armoured = (
            "-----BEGIN SSH SIGNATURE-----\n"
            + base64.b64encode(blob).decode("ascii")
            + "\n-----END SSH SIGNATURE-----\n"
        )
        facts = ssh_signing_facts(armoured)
        assert facts is not None
        signature = SignatureInfo(type="ssh", verified=True, **facts.as_update())

        assert policy_errors(signature, DEFAULT) == []
        assert policy_errors(signature, DEFAULT._replace(hashes=["sha512"])) == [
            "Tag signature hash is sha384; require_hash allows sha512"
        ]

    @pytest.mark.parametrize(
        "algorithm", [None, b"", b"unknown-algorithm", b"ecdsa-sha2-nistp521"]
    )
    def test_p384_without_its_signature_algorithm_fails_default_policy(self, algorithm):
        """A P-384 key's hash is only established by a P-384 signature."""
        public_key = base64.b64decode(
            (SSH_KEYS / "test_ecdsa_384.pub").read_text().split()[1]
        )
        signature_blob = (
            b""
            if algorithm is None
            else b"".join(
                struct.pack(">I", len(part)) + part
                for part in (algorithm, b"\x00" * 16)
            )
        )
        blob = (
            b"SSHSIG"
            + struct.pack(">I", 1)
            + b"".join(
                struct.pack(">I", len(part)) + part
                for part in (public_key, b"git", b"", b"sha512", signature_blob)
            )
        )
        armoured = (
            "-----BEGIN SSH SIGNATURE-----\n"
            + base64.b64encode(blob).decode("ascii")
            + "\n-----END SSH SIGNATURE-----\n"
        )
        facts = ssh_signing_facts(armoured)
        assert facts is not None
        assert facts.key_type == "ecdsa-p384"
        signature = SignatureInfo(type="ssh", verified=True, **facts.as_update())

        assert policy_errors(signature, DEFAULT) != []

    def test_p384_certificate_fails_hash_only_requirement(self):
        """Switching the key checks off leaves the hash check in force."""
        plain_key = base64.b64decode(
            (SSH_KEYS / "test_ecdsa_384.pub").read_text().split()[1]
        )
        key_name_length = struct.unpack_from(">I", plain_key)[0]
        public_key = (
            struct.pack(">I", 40)
            + b"ecdsa-sha2-nistp384-cert-v01@openssh.com"
            + struct.pack(">I", 5)
            + b"nonce"
            + plain_key[4 + key_name_length :]
        )
        signature_blob = b"".join(
            struct.pack(">I", len(part)) + part
            for part in (b"ecdsa-sha2-nistp384", b"\x00" * 16)
        )
        blob = (
            b"SSHSIG"
            + struct.pack(">I", 1)
            + b"".join(
                struct.pack(">I", len(part)) + part
                for part in (public_key, b"git", b"", b"sha512", signature_blob)
            )
        )
        armoured = (
            "-----BEGIN SSH SIGNATURE-----\n"
            + base64.b64encode(blob).decode("ascii")
            + "\n-----END SSH SIGNATURE-----\n"
        )
        facts = ssh_signing_facts(armoured)
        assert facts is not None
        signature = SignatureInfo(type="ssh", verified=True, **facts.as_update())

        assert policy_errors(signature, SigningPolicy(None, 0, ["sha512"])) == [
            "Tag signature hash is sha384; require_hash allows sha512"
        ]

    @pytest.mark.parametrize(
        "pub,algorithm",
        [("test_ecdsa_384.pub", b""), ("test_rsa_4096.pub", b"rsa-sha2-512")],
    )
    def test_sha384_prehash_fails_default_policy(self, pub, algorithm):
        """OpenSSH signs and verifies an SSHSIG only over sha256 or sha512."""
        public_key = base64.b64decode((SSH_KEYS / pub).read_text().split()[1])
        signature_blob = (
            struct.pack(">I", len(algorithm)) + algorithm if algorithm else b""
        )
        blob = (
            b"SSHSIG"
            + struct.pack(">I", 1)
            + b"".join(
                struct.pack(">I", len(part)) + part
                for part in (public_key, b"git", b"", b"sha384", signature_blob)
            )
        )
        armoured = (
            "-----BEGIN SSH SIGNATURE-----\n"
            + base64.b64encode(blob).decode("ascii")
            + "\n-----END SSH SIGNATURE-----\n"
        )
        facts = ssh_signing_facts(armoured)
        assert facts is not None
        signature = SignatureInfo(type="ssh", verified=True, **facts.as_update())

        assert policy_errors(signature, DEFAULT) != []
        assert policy_errors(signature, SigningPolicy(None, 0, ["sha384"])) != []

    @pytest.mark.parametrize(
        "key_name,algorithm",
        [
            (b"ecdsa-p384", b""),
            (b"mldsa-87", b""),
            (b"ecdsa-p384", b"ecdsa-p384"),
            (b"ssh-unknown-cert-v01@openssh.com", b"ecdsa-p384"),
            (b"sk-ecdsa-sha2-nistp384@attacker", b""),
            (b"sk-ecdsa-sha2-nistp384@attacker", b"sk-ecdsa-sha2-nistp384@attacker"),
            (b"sk-ecdsa-p384@openssh.com", b""),
            (b"ECDSA-SHA2-NISTP384", b""),
            (b" ecdsa-sha2-nistp384 ", b""),
            (b"ssh-unknown-cert-v01@openssh.com", b"ECDSA-SHA2-NISTP521"),
            (b"ssh-unknown-cert-v01@openssh.com", b" ecdsa-sha2-nistp521 "),
        ],
    )
    def test_names_spelt_like_policy_names_fail_default_policy(
        self, key_name, algorithm
    ):
        """A raw wire name cannot satisfy the policy as the name it spells."""
        signature_blob = (
            struct.pack(">I", len(algorithm)) + algorithm if algorithm else b""
        )
        blob = (
            b"SSHSIG"
            + struct.pack(">I", 1)
            + b"".join(
                struct.pack(">I", len(part)) + part
                for part in (
                    struct.pack(">I", len(key_name)) + key_name,
                    b"git",
                    b"",
                    b"sha512",
                    signature_blob,
                )
            )
        )
        armoured = (
            "-----BEGIN SSH SIGNATURE-----\n"
            + base64.b64encode(blob).decode("ascii")
            + "\n-----END SSH SIGNATURE-----\n"
        )
        facts = ssh_signing_facts(armoured)
        assert facts is not None
        signature = SignatureInfo(type="ssh", verified=True, **facts.as_update())

        assert policy_errors(signature, DEFAULT) != []
        assert policy_errors(signature, SigningPolicy(None, 0, ["sha512"])) != []


class TestWhenPolicyApplies:
    """Only a required signature, when present, is judged."""

    @pytest.mark.parametrize(
        "config,applies",
        [
            ({}, False),
            ({"require_unsigned": True}, False),
            ({"require_signed": True}, True),
            ({"require_signed": True, "allowed_signature_types": ["ssh"]}, True),
            (
                {"require_unsigned": True, "allowed_signature_types": ["unsigned"]},
                False,
            ),
            (
                {
                    "require_unsigned": True,
                    "allowed_signature_types": ["unsigned", "gpg"],
                },
                True,
            ),
        ],
    )
    def test_config(self, config, applies):
        assert policy_applies(ValidationConfig(**config), _signature("dsa")) is applies

    @pytest.mark.parametrize("sig_type", ["unsigned", "lightweight", "invalid"])
    def test_only_signed_types(self, sig_type):
        config = ValidationConfig(require_signed=True)
        signature = SignatureInfo(type=sig_type, verified=False)

        assert not policy_applies(config, signature)


class TestWorkflowEnforcement:
    """The optional policy runs after a required signature is accepted."""

    async def _validate(self, config: ValidationConfig, signature: SignatureInfo):
        workflow = ValidationWorkflow(config)
        tag = TagInfo(tag_name="v1.2.3", tag_type="annotated", commit_sha="a" * 40)
        with (
            patch.object(workflow, "_fetch_tag_info", return_value=tag),
            patch.object(workflow, "_detect_signature", return_value=signature),
        ):
            return await workflow.validate_tag("v1.2.3")

    @pytest.mark.asyncio
    @pytest.mark.parametrize("key_type", ["ecdsa-p256", "ed25519"])
    async def test_cnsa_policy_refuses_noncompliant_key_types(self, key_type):
        result = await self._validate(
            ValidationConfig(require_signed=True, require_cnsa_compliance=True),
            _signature(key_type),
        )

        assert result.is_valid is False
        assert any(
            e.startswith(f"Tag signing key is {key_type};") for e in result.errors
        )

    @pytest.mark.asyncio
    async def test_cnsa_policy_accepts_rsa_4096(self):
        result = await self._validate(
            ValidationConfig(require_signed=True, require_cnsa_compliance=True),
            _signature("rsa", 4096),
        )

        assert result.is_valid is True, result.errors

    @pytest.mark.asyncio
    @pytest.mark.xfail(
        strict=True, reason="issue #481 rejects unverified SSH signatures"
    )
    async def test_cnsa_policy_rejects_unverified_ssh_signature(self):
        signature = _signature("rsa", 4096, "sha512", "ssh").model_copy(
            update={"verified": False}
        )
        result = await self._validate(
            ValidationConfig(require_signed=True, require_cnsa_compliance=True),
            signature,
        )

        assert result.is_valid is False
        assert result.errors == [
            "Tag has SSH signature but it is not verified; an allowed-signers "
            "file or require_github is needed"
        ]

    @pytest.mark.asyncio
    async def test_hash_only_policy_rejects_unverifiable_gpg(self):
        result = await self._validate(
            ValidationConfig(
                require_signed=True,
                allowed_signature_types=["gpg-unverifiable"],
                require_hash=["sha512"],
            ),
            _signature("rsa", 4096, "sha512", "gpg-unverifiable"),
        )

        assert result.is_valid is False
        assert len(result.errors) == 1
        assert "not available to verify or measure" in result.errors[0]

    @pytest.mark.asyncio
    async def test_unverified_ssh_remains_accepted_when_policy_is_off(self):
        signature = _signature("ecdsa-p256", None, "sha256", "ssh").model_copy(
            update={"verified": False}
        )
        result = await self._validate(
            ValidationConfig(require_signed=True),
            signature,
        )

        assert result.is_valid is True, result.errors

    @pytest.mark.asyncio
    async def test_skipped_without_signing_requirement(self):
        result = await self._validate(
            ValidationConfig(require_cnsa_compliance=True),
            _signature("dsa", None, "sha1"),
        )

        assert result.is_valid is True, result.errors

    @pytest.mark.asyncio
    async def test_type_check_failure_reported_alone(self):
        result = await self._validate(
            ValidationConfig(require_signed=True, allowed_signature_types=["ssh"]),
            _signature("dsa", None, "sha1"),
        )

        assert result.is_valid is False
        assert not any("require_" in e for e in result.errors)

    @pytest.mark.asyncio
    async def test_no_policy_by_default_accepts_legacy_key_types(self):
        for key_type in ("ecdsa-p256", "ed25519"):
            result = await self._validate(
                ValidationConfig(require_signed=True), _signature(key_type)
            )
            assert result.is_valid is True, result.errors

    @pytest.mark.asyncio
    async def test_cnsa_preset_can_be_overridden_by_key_types(self):
        result = await self._validate(
            ValidationConfig(
                require_signed=True,
                require_cnsa_compliance=True,
                require_key_type=["rsa", "ecdsa-p256", "ecdsa-p384"],
            ),
            _signature("ecdsa-p256"),
        )

        assert result.is_valid is True, result.errors


class TestCliInputs:
    """Bad policy inputs fail as invalid input, before the tag is read."""

    @pytest.mark.parametrize(
        "option,value",
        [
            ("--require-key-type", "rsa,ed2551"),
            ("--require-rsa-bits", "big"),
            ("--require-hash", "md5"),
            ("--require-cnsa-compliance", "yes"),
        ],
    )
    def test_rejects(self, tmp_path, option, value):
        result = CliRunner().invoke(
            app,
            ["verify", "v1.0.0", "--path", str(tmp_path), "--json", option, value],
        )

        assert result.exit_code == EXIT_INVALID_INPUT
        assert (
            option.lstrip("-").replace("-", "_")
            in json.loads(strip_ansi_codes(result.stdout))["error"]
        )

    def test_blank_policy_inputs_leave_checks_unset(self, tmp_path):
        result = CliRunner().invoke(
            app,
            [
                "verify",
                "v1.0.0",
                "--path",
                str(tmp_path),
                "--permit-missing",
                "--json",
                "--require-key-type",
                "",
                "--require-rsa-bits",
                "",
                "--require-hash",
                "",
            ],
        )

        assert result.exit_code == 0, result.stdout
        assert not any(
            "require_" in error
            for error in json.loads(strip_ansi_codes(result.stdout)).get("errors", [])
        )

    def test_cnsa_preset_is_reported_in_policy_error(self):
        errors = policy_errors(
            _signature("ecdsa-p256"),
            SigningPolicy(
                ["rsa", "ecdsa-p384", "ecdsa-p521"],
                3072,
                ["sha384", "sha512"],
                key_types_from_preset=True,
                rsa_bits_from_preset=True,
                hashes_from_preset=True,
            ),
        )

        assert errors[0].startswith(
            "Tag signing key is ecdsa-p256; require_key_type (CNSA preset) allows"
        )


class TestReporting:
    """JSON, the console summary and the step summary carry the facts."""

    def test_facts_reported(self):
        from tag_validate.cli_verify_output import build_console_output
        from tag_validate.github_summary import build_summary_markdown
        from tag_validate.models import ValidationResult

        config = ValidationConfig(require_signed=True, require_cnsa_compliance=True)
        result = ValidationResult(
            tag_name="v1.0.0",
            config=config,
            signature_info=_signature("rsa", 2048, "sha256"),
        )

        details = build_console_output(result)["signature_details"]
        assert details["signing_key_type"] == "rsa"
        assert details["signing_key_bits"] == 2048
        assert details["signing_hash"] == "sha256"

        markdown = "\n".join(build_summary_markdown(result, "v1.0.0"))
        assert "| **Signing Key Type** | `rsa` |" in markdown
        assert "| **Signing Key Bits** | `2048` |" in markdown
        assert "| **Signature Hash** | `sha256` |" in markdown

        summary = ValidationWorkflow(config).create_validation_summary(result)
        assert "Tag Signing ❌" in summary
        assert "Signing Key Bits: 2048" in summary
