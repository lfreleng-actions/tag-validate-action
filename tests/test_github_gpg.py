# SPDX-FileCopyrightText: 2026 Linux Foundation
# SPDX-License-Identifier: Apache-2.0

"""
Tests for verifying GPG tags against the signer's keys on GitHub.

Each test generates throwaway keys with GnuPG at run time and serves
them through a mocked GitHub API; the default keyring stays empty, so
every signature is unverifiable on the runner.
"""

import json
import shutil
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from tag_validate.cli import app
from tag_validate.github_keys import GitHubKeysClient
from tag_validate.models import (
    GPGKeyInfo,
    SignatureInfo,
    ValidationConfig,
    ValidationResult,
)
from tag_validate.workflow import ValidationWorkflow
from tests import test_gpg_trust as gpg_trust_tests
from tests.test_gpg_trust import (
    LATER,
    PAST,
    Signer,
    _gpg,
)

# The GnuPG fixtures of the supplied-key tests, shared here
default_home = gpg_trust_tests.default_home
signer = gpg_trust_tests.signer

pytestmark = pytest.mark.skipif(
    shutil.which("gpg") is None, reason="GnuPG is not installed"
)

TAGGER_EMAIL = "test@example.org"
TOKEN = "test-token"


class FakeGitHub:
    """GPG keys and email lookups served in place of the GitHub API."""

    def __init__(self) -> None:
        self.keys: dict[str, list[GPGKeyInfo]] = {}
        self.emails: dict[str, str] = {}
        self.key_requests: list[str] = []

    def register(
        self,
        signer: Signer,
        username: str,
        primary: str,
        subkeys: tuple[str, ...] = (),
        revoked: bool = False,
        revoked_subkeys: tuple[str, ...] = (),
    ) -> None:
        """Register a signer's public key to a GitHub account."""
        raw_key = _gpg(signer.home, "--armor", "--export", primary)
        self.keys.setdefault(username, []).append(
            GPGKeyInfo(
                id=len(self.keys) + 1,
                key_id=primary[-16:],
                created_at="2020-01-01T00:00:00Z",
                can_sign=True,
                revoked=revoked,
                raw_key=raw_key,
                subkeys=[
                    GPGKeyInfo(
                        id=100 + index,
                        key_id=subkey[-16:],
                        created_at="2020-01-01T00:00:00Z",
                        can_sign=True,
                        revoked=subkey in revoked_subkeys,
                    )
                    for index, subkey in enumerate(subkeys)
                ],
            )
        )


@pytest.fixture
def github(monkeypatch: pytest.MonkeyPatch) -> Iterator[FakeGitHub]:
    """Replace GitHubKeysClient's network calls with a FakeGitHub."""
    fake = FakeGitHub()

    async def enter(self):
        return self

    async def leave(self, *args):
        return None

    async def user_details(self, username):
        return {"login": username, "name": None, "email": None}

    async def lookup(self, email):
        return fake.emails.get(email)

    async def gpg_keys(self, username):
        fake.key_requests.append(username)
        return fake.keys.get(username, [])

    monkeypatch.setattr(GitHubKeysClient, "__aenter__", enter)
    monkeypatch.setattr(GitHubKeysClient, "__aexit__", leave)
    monkeypatch.setattr(GitHubKeysClient, "get_user_details", user_details)
    monkeypatch.setattr(GitHubKeysClient, "lookup_username_by_email", lookup)
    monkeypatch.setattr(GitHubKeysClient, "get_user_gpg_keys", gpg_keys)
    yield fake


async def _validate(
    signer: Signer,
    token: str | None = TOKEN,
    owners: list[str] | None = None,
    **config: Any,
):
    # The signers' Ed25519 keys fall outside the default signing-key policy
    config = {
        "require_key_type": None,
        "require_rsa_bits": 0,
        "require_hash": None,
        **config,
    }
    workflow = ValidationWorkflow(
        ValidationConfig(require_github=True, **config), repo_path=signer.repo
    )
    return await workflow.validate_tag(
        "v1.0.0", github_token=token, require_owners=owners
    )


def _signature(result: ValidationResult) -> SignatureInfo:
    assert result.signature_info is not None
    return result.signature_info


class TestGitHubGpgVerification:
    """An unverifiable GPG signature is verified against keys on GitHub."""

    async def test_key_registered_as_primary_passes(self, signer, github):
        fpr = signer.new_key("dev@example.org")
        signer.tag("v1.0.0", fpr)
        github.emails[TAGGER_EMAIL] = "dev"
        github.register(signer, "dev", fpr)

        result = await _validate(signer, allowed_signature_types=["gpg"])

        assert result.is_valid, result.errors
        assert _signature(result).type == "gpg"
        assert _signature(result).verified
        assert _signature(result).key_source == "github"
        assert _signature(result).primary_fingerprint == fpr
        assert [k.username for k in result.key_verifications] == ["dev"]
        assert result.key_verifications[0].key_registered
        assert result.key_verifications[0].user_enumerated

    async def test_key_registered_as_subkey_passes(self, signer, github):
        fpr = signer.new_key("dev@example.org")
        sub = signer.add_subkey(fpr)
        signer.tag("v1.0.0", sub)
        github.emails[TAGGER_EMAIL] = "dev"
        github.register(signer, "dev", fpr, subkeys=(sub,))

        result = await _validate(signer)

        assert result.is_valid, result.errors
        assert _signature(result).key_source == "github"
        assert _signature(result).primary_fingerprint == fpr

    async def test_unverifiable_allowed_type_passes_registered_signer(
        self, signer, github
    ):
        fpr = signer.new_key("dev@example.org")
        signer.tag("v1.0.0", fpr)
        github.register(signer, "dev", fpr)

        result = await _validate(
            signer, owners=["dev"], allowed_signature_types=["ssh", "gpg-unverifiable"]
        )

        assert result.is_valid, result.errors
        assert _signature(result).type == "gpg"

    async def test_key_not_registered_fails(self, signer, github):
        fpr = signer.new_key("dev@example.org")
        other = signer.new_key("other@example.org")
        signer.tag("v1.0.0", fpr)
        github.emails[TAGGER_EMAIL] = "dev"
        github.register(signer, "dev", other)

        result = await _validate(
            signer, allowed_signature_types=["ssh", "gpg-unverifiable"]
        )

        assert not result.is_valid
        assert any("not registered to GitHub user @dev" in e for e in result.errors)

    async def test_tagger_without_account_fails(self, signer, github):
        fpr = signer.new_key("dev@example.org")
        signer.tag("v1.0.0", fpr)
        github.register(signer, "dev", fpr)

        result = await _validate(signer)

        assert not result.is_valid
        assert any("no username provided" in e for e in result.errors)

    async def test_key_registered_outside_required_owners_fails(self, signer, github):
        fpr = signer.new_key("dev@example.org")
        signer.tag("v1.0.0", fpr)
        github.emails[TAGGER_EMAIL] = "dev"
        github.register(signer, "dev", fpr)

        result = await _validate(signer, owners=["maintainer"])

        assert not result.is_valid
        assert any("required owners: maintainer" in e for e in result.errors)

    async def test_key_revoked_on_github_fails(self, signer, github):
        fpr = signer.new_key("dev@example.org")
        signer.tag("v1.0.0", fpr)
        github.register(signer, "dev", fpr, revoked=True)

        result = await _validate(signer, owners=["dev"])

        assert not result.is_valid
        assert any("has been revoked" in e for e in result.errors)

    async def test_subkey_revoked_on_github_fails(self, signer, github):
        fpr = signer.new_key("dev@example.org")
        sub = signer.add_subkey(fpr)
        signer.tag("v1.0.0", sub)
        github.register(signer, "dev", fpr, subkeys=(sub,), revoked_subkeys=(sub,))

        result = await _validate(signer, owners=["dev"])

        assert not result.is_valid
        assert any("subkey" in e and "has been revoked" in e for e in result.errors)

    async def test_email_owner_matches_signer_not_tagger(self, signer, github):
        fpr = signer.new_key("dev@example.org")
        signer.tag("v1.0.0", fpr)
        github.emails["dev@example.org"] = "dev"
        github.register(signer, "dev", fpr)

        result = await _validate(signer, owners=["dev@example.org"])

        assert result.is_valid, result.errors
        assert result.key_verifications[0].user_email == "dev@example.org"

    async def test_email_owner_matching_only_tagger_fails(self, signer, github):
        fpr = signer.new_key("dev@example.org")
        signer.tag("v1.0.0", fpr)
        github.emails[TAGGER_EMAIL] = "dev"
        github.register(signer, "dev", fpr)

        result = await _validate(signer, owners=[TAGGER_EMAIL])

        assert not result.is_valid
        assert any("does not match required owner" in e for e in result.errors)

    async def test_revoked_key_fails(self, signer, github):
        fpr = signer.new_key("dev@example.org")
        signer.tag("v1.0.0", fpr)
        signer.revoke(fpr)
        github.register(signer, "dev", fpr)

        result = await _validate(signer, owners=["dev"], permit_expired_key=True)

        assert not result.is_valid
        assert any("has been revoked" in e for e in result.errors)

    @pytest.mark.parametrize("permit", [False, True])
    async def test_expired_key(self, signer, github, permit):
        fpr = signer.new_key("dev@example.org", expire="2y", at=PAST)
        signer.tag("v1.0.0", fpr)
        signer.set_expiry(fpr, "seconds=1", at=LATER)
        github.register(signer, "dev", fpr)

        result = await _validate(signer, owners=["dev"], permit_expired_key=permit)

        assert result.is_valid is permit, result.errors
        if permit:
            assert _signature(result).key_expired
            assert _signature(result).key_source == "github"
        else:
            assert any("permit_expired_key is not set" in e for e in result.errors)

    async def test_bad_signature_fails(self, signer, github):
        fpr = signer.new_key("dev@example.org")
        signer.tag("v1.0.0", fpr, tamper=True)
        github.register(signer, "dev", fpr)

        result = await _validate(signer, owners=["dev"])

        assert not result.is_valid
        assert any("does not verify against key" in e for e in result.errors)

    async def test_no_token_fails(self, signer, github):
        fpr = signer.new_key("dev@example.org")
        signer.tag("v1.0.0", fpr)
        github.register(signer, "dev", fpr)

        result = await _validate(signer, token=None, owners=["dev"])

        assert not result.is_valid
        assert any("GitHub token is required" in e for e in result.errors)
        assert github.key_requests == []

    async def test_trusted_keys_set_fetches_no_key(self, signer, github, tmp_path):
        fpr = signer.new_key("dev@example.org")
        other = signer.new_key("other@example.org")
        signer.tag("v1.0.0", fpr)
        github.register(signer, "dev", fpr)
        keys = signer.export(tmp_path / "keys.asc", other)

        result = await _validate(
            signer,
            owners=["dev"],
            trusted_gpg_keys=str(keys),
            allowed_signature_types=["ssh", "gpg-unverifiable"],
        )

        assert not result.is_valid
        assert _signature(result).type == "gpg-unverifiable"
        assert any("trusted_gpg_keys" in e for e in result.errors)
        assert github.key_requests == []

    async def test_fingerprint_pin_applies(self, signer, github):
        fpr = signer.new_key("dev@example.org")
        other = signer.new_key("other@example.org")
        signer.tag("v1.0.0", fpr)
        github.register(signer, "dev", fpr)

        pinned = await _validate(signer, owners=["dev"], require_fingerprints=[fpr])
        mismatched = await _validate(
            signer, owners=["dev"], require_fingerprints=[other]
        )

        assert pinned.is_valid, pinned.errors
        assert not mismatched.is_valid
        assert any("pinned fingerprint" in e for e in mismatched.errors)

    def test_cli_reports_github_key_source(
        self, signer, github, monkeypatch, tmp_path: Path
    ):
        fpr = signer.new_key("dev@example.org")
        signer.tag("v1.0.0", fpr)
        github.register(signer, "dev", fpr)
        monkeypatch.setenv("TAG_VALIDATE_GPG_KEY_DETAILS", "true")

        result = CliRunner().invoke(
            app,
            [
                "verify",
                "v1.0.0",
                "--path",
                str(signer.repo),
                "--json",
                "--require-owner",
                "dev",
                "--require-signed",
                "ssh,gpg-unverifiable",
                "--require-key-type",
                "any",
                "--require-rsa-bits",
                "0",
                "--require-hash",
                "any",
                "--token",
                TOKEN,
            ],
        )

        output = json.loads(result.stdout)
        assert result.exit_code == 0, output
        assert output["signature_type"] == "gpg"
        assert output["key_verifications"][0]["key_registered"] is True
        assert output["signature_details"]["key_source"] == "github"
