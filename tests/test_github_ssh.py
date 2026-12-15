# SPDX-FileCopyrightText: 2026 GitHub Copilot
# SPDX-License-Identifier: Apache-2.0

"""Tests for verifying SSH tags against GitHub's signing-key registry."""

import os
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest

from tag_validate.github_keys import GitHubKeysClient
from tag_validate.models import (
    SignatureInfo,
    SSHKeyInfo,
    ValidationConfig,
    ValidationResult,
)
from tag_validate.signature import fingerprint_from_ssh_signature
from tag_validate.workflow import ValidationWorkflow

TAGGER_EMAIL = "tagger@example.org"
TOKEN = "test-token"

ssh_keygen_required = pytest.mark.skipif(
    shutil.which("ssh-keygen") is None or shutil.which("git") is None,
    reason="git or ssh-keygen is unavailable",
)


def _run_git(repo: Path, *args: str, input: str | None = None) -> str:
    result = subprocess.run(
        ["git", *args],
        cwd=repo,
        input=input,
        capture_output=True,
        text=True,
        check=True,
    )
    return result.stdout.strip()


@pytest.fixture
def ssh_repo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> dict[str, Path | str]:
    """Create a real SSH-signed tag in a repository with isolated Git config."""
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", os.devnull)
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")

    repo = tmp_path / "repo"
    repo.mkdir()
    _run_git(repo, "init", "-q")
    _run_git(repo, "config", "user.name", "Tagger")
    _run_git(repo, "config", "user.email", TAGGER_EMAIL)
    _run_git(repo, "commit", "--allow-empty", "-m", "initial")

    key = tmp_path / "signing-key"
    subprocess.run(
        [
            "ssh-keygen",
            "-q",
            "-t",
            "ecdsa",
            "-b",
            "384",
            "-N",
            "",
            "-C",
            "test-signing-key",
            "-f",
            str(key),
        ],
        check=True,
        capture_output=True,
    )
    _run_git(repo, "config", "gpg.format", "ssh")
    _run_git(repo, "config", "user.signingkey", str(key))
    _run_git(repo, "tag", "-s", "v1.0.0", "-m", "Release v1.0.0")
    monkeypatch.chdir(repo)
    return {
        "repo": repo,
        "key": key,
        "public_key": Path(f"{key}.pub").read_text().strip(),
    }


class FakeGitHub:
    """Serve SSH signing keys in place of the GitHub API."""

    def __init__(self) -> None:
        self.keys: dict[str, list[SSHKeyInfo]] = {}
        self.authentication_keys: dict[str, list[str]] = {}
        self.emails: dict[str, str] = {}
        self.key_requests: list[str] = []

    def register(self, username: str, public_key: str) -> None:
        self.keys.setdefault(username, []).append(
            SSHKeyInfo(
                id=len(self.keys) + 1,
                key=public_key,
                title="test signing key",
                created_at="2026-01-01T00:00:00Z",
            )
        )

    def register_authentication_key(self, username: str, public_key: str) -> None:
        self.authentication_keys.setdefault(username, []).append(public_key)


@pytest.fixture
def github(monkeypatch: pytest.MonkeyPatch) -> FakeGitHub:
    fake = FakeGitHub()

    async def enter(_self):
        return _self

    async def leave(_self, *_args):
        return None

    async def user_details(_self, username):
        return {"login": username, "name": None, "email": None}

    async def lookup(_self, email):
        return fake.emails.get(email)

    async def ssh_keys(_self, username):
        fake.key_requests.append(username)
        return fake.keys.get(username, [])

    monkeypatch.setattr(GitHubKeysClient, "__aenter__", enter)
    monkeypatch.setattr(GitHubKeysClient, "__aexit__", leave)
    monkeypatch.setattr(GitHubKeysClient, "get_user_details", user_details)
    monkeypatch.setattr(GitHubKeysClient, "lookup_username_by_email", lookup)
    monkeypatch.setattr(GitHubKeysClient, "get_user_ssh_keys", ssh_keys)
    return fake


def _workflow(repo: Path, **config: Any) -> ValidationWorkflow:
    return ValidationWorkflow(
        ValidationConfig(
            require_key_type=None,
            require_rsa_bits=0,
            require_hash=None,
            **config,
        ),
        repo_path=repo,
    )


def _tag_object(repo: Path) -> str:
    return _run_git(repo, "cat-file", "tag", "v1.0.0")


def _tamper_tag(repo: Path) -> None:
    content = _tag_object(repo).replace("Release v1.0.0", "Tampered v1.0.0")
    tag_object = _run_git(
        repo, "hash-object", "-t", "tag", "-w", "--stdin", input=content
    )
    _run_git(repo, "update-ref", "refs/tags/v1.0.0", tag_object)


def _assert_signature_verified(result: ValidationResult) -> SignatureInfo:
    assert result.signature_info is not None
    assert result.signature_info.type == "ssh"
    assert result.signature_info.verified
    assert result.signature_info.key_source == "github"
    return result.signature_info


@ssh_keygen_required
class TestSSHSignatureRequirements:
    """Unverified SSH signatures no longer satisfy signing requirements."""

    def test_legacy_boolean_rejects_unverified_ssh(self):
        workflow = _workflow(Path.cwd(), require_signed=True)
        result = ValidationResult(tag_name="v1.0.0", config=workflow.config)
        signature = SignatureInfo(type="ssh", verified=False)

        assert not workflow._check_signature_requirements(signature, result)
        assert any(
            "allowed-signers file or require_github" in error for error in result.errors
        )

    def test_type_list_rejects_unverified_ssh(self):
        workflow = _workflow(
            Path.cwd(), allowed_signature_types=["ssh", "gpg-unverifiable"]
        )
        result = ValidationResult(tag_name="v1.0.0", config=workflow.config)
        signature = SignatureInfo(type="ssh", verified=False)

        assert not workflow._check_signature_requirements(signature, result)
        assert any("SSH" in error and "verified" in error for error in result.errors)

    def test_gpg_unverifiable_type_remains_explicitly_allowable(self):
        workflow = _workflow(Path.cwd(), allowed_signature_types=["gpg-unverifiable"])
        result = ValidationResult(tag_name="v1.0.0", config=workflow.config)
        signature = SignatureInfo(type="gpg-unverifiable", verified=False)

        assert workflow._check_signature_requirements(signature, result)


@ssh_keygen_required
class TestGitHubSSHVerification:
    """GitHub signing-key verification must verify the SSH signature itself."""

    async def test_registered_key_verifies_and_satisfies_policy(self, ssh_repo, github):
        repo = ssh_repo["repo"]
        assert isinstance(repo, Path)
        public_key = ssh_repo["public_key"]
        assert isinstance(public_key, str)
        github.register("dev", public_key)
        github.emails[TAGGER_EMAIL] = "dev"

        result = await _workflow(
            repo,
            require_github=True,
            require_cnsa_compliance=True,
            allowed_signature_types=["ssh", "gpg-unverifiable"],
        ).validate_tag("v1.0.0", github_token=TOKEN)

        assert result.is_valid, result.errors
        signature = _assert_signature_verified(result)
        assert signature.signer_email == TAGGER_EMAIL
        assert signature.signing_key_type == "ecdsa-p384"
        assert signature.signing_hash == "sha384"
        assert [key.username for key in result.key_verifications] == ["dev"]
        assert result.key_verifications[0].key_registered
        assert result.key_verifications[0].user_email == TAGGER_EMAIL
        assert github.key_requests == ["dev"]

    async def test_registered_owner_key_verifies(self, ssh_repo, github):
        repo = ssh_repo["repo"]
        assert isinstance(repo, Path)
        public_key = ssh_repo["public_key"]
        assert isinstance(public_key, str)
        github.register("dev", public_key)

        result = await _workflow(
            repo,
            require_github=True,
            allowed_signature_types=["ssh"],
        ).validate_tag("v1.0.0", github_token=TOKEN, require_owners=["dev"])

        assert result.is_valid, result.errors
        _assert_signature_verified(result)
        assert [key.username for key in result.key_verifications] == ["dev"]
        assert github.key_requests == ["dev"]

    async def test_certificate_is_looked_up_by_its_wrapped_plain_key(
        self, ssh_repo, github, tmp_path
    ):
        repo = ssh_repo["repo"]
        key = ssh_repo["key"]
        public_key = ssh_repo["public_key"]
        assert isinstance(repo, Path)
        assert isinstance(key, Path)
        assert isinstance(public_key, str)
        ca = tmp_path / "ca"
        subprocess.run(
            ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(ca)],
            check=True,
            capture_output=True,
        )
        subprocess.run(
            [
                "ssh-keygen",
                "-q",
                "-s",
                str(ca),
                "-I",
                "test-certificate",
                "-n",
                TAGGER_EMAIL,
                f"{key}.pub",
            ],
            check=True,
            capture_output=True,
        )
        _run_git(repo, "config", "user.signingkey", f"{key}-cert.pub")
        _run_git(repo, "tag", "-f", "-s", "v1.0.0", "-m", "Release v1.0.0")
        github.register("dev", public_key)
        github.emails[TAGGER_EMAIL] = "dev"

        result = await _workflow(
            repo,
            require_github=True,
            allowed_signature_types=["ssh"],
        ).validate_tag("v1.0.0", github_token=TOKEN)

        assert not result.is_valid
        tag_object = _tag_object(repo)
        plain_fingerprint = fingerprint_from_ssh_signature(tag_object, plain=True)
        assert plain_fingerprint is not None
        assert fingerprint_from_ssh_signature(tag_object) != plain_fingerprint
        assert github.key_requests == ["dev"]
        assert any(
            plain_fingerprint in error and "does not verify" in error
            for error in result.errors
        )

    @pytest.mark.parametrize(
        "registered_user,owners,tamper",
        [
            ("other", None, False),
            (None, None, False),
            ("dev", ["other"], False),
            ("dev", None, True),
        ],
    )
    async def test_unregistered_or_bad_signature_fails(
        self, ssh_repo, github, registered_user, owners, tamper
    ):
        repo = ssh_repo["repo"]
        assert isinstance(repo, Path)
        public_key = ssh_repo["public_key"]
        assert isinstance(public_key, str)
        if registered_user:
            github.register(registered_user, public_key)
        github.emails[TAGGER_EMAIL] = "dev"
        if tamper:
            _tamper_tag(repo)

        result = await _workflow(
            repo,
            require_github=True,
            allowed_signature_types=["ssh", "gpg-unverifiable"],
        ).validate_tag("v1.0.0", github_token=TOKEN, require_owners=owners)

        assert not result.is_valid
        assert result.errors
        assert any(
            "SSH signing key" in error or "SSH signature" in error
            for error in result.errors
        )

    async def test_authentication_key_is_not_a_signing_key(self, ssh_repo, github):
        repo = ssh_repo["repo"]
        assert isinstance(repo, Path)
        public_key = ssh_repo["public_key"]
        assert isinstance(public_key, str)
        github.register_authentication_key("dev", public_key)
        github.emails[TAGGER_EMAIL] = "dev"

        result = await _workflow(
            repo, require_github=True, allowed_signature_types=["ssh"]
        ).validate_tag("v1.0.0", github_token=TOKEN)

        assert not result.is_valid
        assert any("not registered to GitHub user @dev" in e for e in result.errors)
        assert github.key_requests == ["dev"]

    async def test_temporary_allowed_signers_file_is_removed_on_failure(
        self, ssh_repo, github, monkeypatch
    ):
        repo = ssh_repo["repo"]
        assert isinstance(repo, Path)
        public_key = ssh_repo["public_key"]
        assert isinstance(public_key, str)
        github.register("dev", public_key)
        github.emails[TAGGER_EMAIL] = "dev"
        _tamper_tag(repo)

        from tag_validate import signature as signature_module

        original_run_git = signature_module.run_git
        allowed_signers_paths: list[Path] = []

        def capture_run_git(args, **kwargs):
            for arg in args:
                if str(arg).startswith("gpg.ssh.allowedSignersFile="):
                    allowed_signers_paths.append(Path(str(arg).split("=", 1)[1]))
            return original_run_git(args, **kwargs)

        monkeypatch.setattr(signature_module, "run_git", capture_run_git)
        result = await _workflow(
            repo, require_github=True, allowed_signature_types=["ssh"]
        ).validate_tag("v1.0.0", github_token=TOKEN)

        assert not result.is_valid
        assert allowed_signers_paths
        assert all(not path.exists() for path in allowed_signers_paths)

    async def test_allowed_signers_file_without_key_does_not_verify(
        self, ssh_repo, tmp_path
    ):
        repo = ssh_repo["repo"]
        assert isinstance(repo, Path)
        other_key = tmp_path / "other-key"
        subprocess.run(
            ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(other_key)],
            check=True,
            capture_output=True,
        )
        allowed = tmp_path / "allowed_signers"
        allowed.write_text(
            f'{TAGGER_EMAIL} namespaces="git" '
            f"{Path(f'{other_key}.pub').read_text().strip()}\n"
        )
        _run_git(repo, "config", "gpg.ssh.allowedSignersFile", str(allowed))

        result = await _workflow(repo, require_signed=True).validate_tag("v1.0.0")

        assert not result.is_valid
        assert result.signature_info is not None
        assert result.signature_info.verified is False
        assert any(
            "allowed-signers file or require_github" in error for error in result.errors
        )

    async def test_allowed_signers_file_still_verifies_without_github(
        self, ssh_repo, github
    ):
        repo = ssh_repo["repo"]
        assert isinstance(repo, Path)
        allowed = repo.parent / "allowed_signers"
        allowed.write_text(
            f'{TAGGER_EMAIL} namespaces="git" {ssh_repo["public_key"]}\n'
        )
        _run_git(repo, "config", "gpg.ssh.allowedSignersFile", str(allowed))

        result = await _workflow(repo, require_signed=True).validate_tag("v1.0.0")

        assert result.is_valid, result.errors
        assert result.signature_info is not None
        assert result.signature_info.verified
        assert result.signature_info.key_source != "github"
        assert github.key_requests == []

    async def test_require_github_fails_closed_for_unverified_signature(self, ssh_repo):
        repo = ssh_repo["repo"]
        assert isinstance(repo, Path)
        workflow = _workflow(repo, require_github=True)
        result = ValidationResult(tag_name="v1.0.0", config=workflow.config)

        await workflow._verify_github_key_step(
            result,
            SignatureInfo(type="ssh", verified=False),
            "dev",
            TOKEN,
            None,
        )

        assert result.is_valid is False
        assert any("no verified signature" in error for error in result.errors)
