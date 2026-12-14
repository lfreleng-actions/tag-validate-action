# SPDX-FileCopyrightText: 2026 Linux Foundation
# SPDX-License-Identifier: Apache-2.0

"""
Tests for verifying GPG tags against supplied keys and pinned fingerprints.

Each test generates throwaway keys with GnuPG at run time; no key
material lives in the repository.
"""

import json
import os
import shutil
import subprocess
from collections.abc import Iterator
from datetime import datetime, timedelta
from pathlib import Path

import pytest
from typer.testing import CliRunner

from tag_validate.cli import app
from tag_validate.gpg_trust import (
    GpgTrustError,
    configured_gpg_program,
    git_run_directory,
    gpg_executable,
    inspect_key_file,
    parse_fingerprints,
)
from tag_validate.models import SignatureInfo, ValidationConfig, ValidationResult
from tag_validate.signature import SignatureDetector
from tag_validate.workflow import ValidationWorkflow

pytestmark = pytest.mark.skipif(
    shutil.which("gpg") is None, reason="GnuPG is not installed"
)

runner = CliRunner()

PAST = "20200101T000000"
SIGNED = "20200601T000000"
LATER = "20210101T000000"
FAKED_TIME_FORMAT = "%Y%m%dT%H%M%S"
EXIT_INVALID_INPUT = 3


def _gpg(home: Path, *args: str, stdin: str | None = None) -> str:
    """Run gpg against a home and return its stdout."""
    result = subprocess.run(
        [
            "gpg",
            "--batch",
            "--no-tty",
            "--passphrase",
            "",
            "--pinentry-mode",
            "loopback",
            *args,
        ],
        input=stdin,
        capture_output=True,
        text=True,
        env={**os.environ, "GNUPGHOME": str(home)},
        check=True,
    )
    return result.stdout


def _git(repo: Path, *args: str, stdin: str | None = None) -> str:
    """Run git in a repository and return its stripped stdout."""
    return subprocess.run(
        ["git", "-c", "user.name=Test", "-c", "user.email=test@example.org", *args],
        cwd=repo,
        input=stdin,
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()


def _new_home(path: Path) -> Path:
    path.mkdir(mode=0o700)
    return path


class Signer:
    """A GnuPG home that generates keys and signs tags."""

    def __init__(self, home: Path, repo: Path) -> None:
        self.home = home
        self.repo = repo
        self.expiry_changes = 0

    def new_key(
        self,
        email: str,
        expire: str = "0",
        at: str = PAST,
        name: str = "Test",
        algo: str = "ed25519",
    ) -> str:
        """Create a signing key and return its primary fingerprint.

        The clock is frozen, so the key and its self-signature date from
        exactly ``at``.
        """
        _gpg(
            self.home,
            "--faked-system-time",
            f"{at}!",
            "--quick-gen-key",
            f"{name} <{email}>",
            algo,
            "sign",
            expire,
        )
        listing = _gpg(self.home, "--with-colons", "--list-keys", email)
        return next(
            line.split(":")[9]
            for line in listing.splitlines()
            if line.startswith("fpr:")
        )

    def add_subkey(self, primary: str, algo: str = "ed25519") -> str:
        """Add a signing subkey and return its fingerprint."""
        _gpg(
            self.home,
            "--faked-system-time",
            f"{PAST}!",
            "--quick-add-key",
            primary,
            algo,
            "sign",
            "0",
        )
        listing = _gpg(self.home, "--with-colons", "--list-keys", primary)
        return [
            line.split(":")[9]
            for line in listing.splitlines()
            if line.startswith("fpr:")
        ][-1]

    def export(self, path: Path, *fingerprints: str) -> Path:
        """Write the public keys to an armoured file."""
        path.write_text(_gpg(self.home, "--armor", "--export", *fingerprints))
        return path

    def tag(
        self,
        name: str,
        key: str,
        at: str = SIGNED,
        sig_expire: str | None = None,
        tamper: bool = False,
    ) -> None:
        """Create a tag signed by ``key`` at a faked time.

        With ``tamper``, the message changes after signing, so the
        signature is bad.
        """
        head = _git(self.repo, "rev-parse", "HEAD")
        body = (
            f"object {head}\ntype commit\ntag {name}\n"
            "tagger Test <test@example.org> 1600000000 +0000\n\nRelease\n"
        )
        expire = ["--default-sig-expire", sig_expire] if sig_expire else []
        signature = _gpg(
            self.home,
            "--faked-system-time",
            at,
            *expire,
            "-u",
            f"{key}!",
            "--armor",
            "--detach-sign",
            stdin=body,
        )
        if tamper:
            body = body.replace("Release", "Tampered")
        obj = _git(self.repo, "mktag", stdin=body + signature)
        _git(self.repo, "update-ref", f"refs/tags/{name}", obj)

    def set_expiry(
        self, primary: str, expire: str, at: str, subkey: str | None = None
    ) -> None:
        """Change when a key, or one of its subkeys, expires.

        GnuPG honours only the newest self-signature, so each change is
        made on a clock frozen one second after the last, counted from
        ``at``. That keeps it newer than a key created at ``at``.
        """
        self.expiry_changes += 1
        when = datetime.strptime(at, FAKED_TIME_FORMAT) + timedelta(
            seconds=self.expiry_changes
        )
        _gpg(
            self.home,
            "--faked-system-time",
            f"{when.strftime(FAKED_TIME_FORMAT)}!",
            "--quick-set-expire",
            primary,
            expire,
            *([subkey] if subkey else []),
        )

    def revoke(self, primary: str) -> None:
        """Import the key's generated revocation certificate."""
        cert = (self.home / "openpgp-revocs.d" / f"{primary}.rev").read_text()
        _gpg(self.home, "--import", stdin=cert.replace(":-----BEGIN", "-----BEGIN"))


def _kill_agents(home: Path) -> None:
    subprocess.run(
        ["gpgconf", "--homedir", str(home), "--kill", "all"],
        capture_output=True,
        check=False,
    )


@pytest.fixture
def default_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Path]:
    """Point the default GnuPG keyring at an empty home for the test."""
    home = _new_home(tmp_path / "default-gnupg")
    monkeypatch.setenv("GNUPGHOME", str(home))
    yield home
    _kill_agents(home)


@pytest.fixture
def signer(tmp_path: Path, default_home: Path) -> Iterator[Signer]:
    """A repository with one commit, and a separate home holding secret keys."""
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q")
    _git(repo, "commit", "-q", "--allow-empty", "-m", "Initial")
    home = _new_home(tmp_path / "signer-gnupg")
    yield Signer(home, repo)
    _kill_agents(home)


def _verify(signer: Signer, tag: str, *args: str) -> tuple[int, dict]:
    result = runner.invoke(
        app, ["verify", tag, "--path", str(signer.repo), "--json", *args]
    )
    return result.exit_code, json.loads(result.stdout) if result.stdout else {}


def _keyring_listing(home: Path) -> str:
    return subprocess.run(
        ["gpg", "--batch", "--with-colons", "--list-keys"],
        capture_output=True,
        text=True,
        env={**os.environ, "GNUPGHOME": str(home)},
        check=False,
    ).stdout


class TestParseFingerprints:
    """Parsing of the require_fingerprint list."""

    def test_accepts_grouped_and_listed_fingerprints(self):
        fpr = "89B02864103FDF27E3069BD2BBD9040D7B3B22EB"
        grouped = "89b0 2864 103f df27 e306  9bd2 bbd9 040d 7b3b 22eb"
        other = "9A334AEC4FA6FACB2B7347659C80B891CA0ED56D"
        assert parse_fingerprints(f"{grouped}, {other},{fpr}") == [fpr, other]

    @pytest.mark.parametrize(
        "value", ["", " , ", "BBD9040D7B3B22EB", "0x7B3B22EB", "Z" * 40, "A" * 41]
    )
    def test_refuses_key_ids_and_malformed_values(self, value):
        with pytest.raises(GpgTrustError):
            parse_fingerprints(value)


class TestGpgExecutable:
    """GnuPG is run by absolute path, never from a relative PATH entry."""

    def test_skips_relative_path_entries(self, tmp_path, monkeypatch):
        fake = tmp_path / "bin" / "gpg"
        fake.parent.mkdir()
        fake.write_text("#!/bin/sh\nexit 0\n")
        fake.chmod(0o755)
        monkeypatch.chdir(tmp_path)
        real = shutil.which("gpg")
        assert real is not None
        monkeypatch.setenv("PATH", os.pathsep.join(["bin", str(Path(real).parent)]))

        assert gpg_executable() == os.path.abspath(real)

    def test_missing_gpg_is_an_error(self, tmp_path, monkeypatch):
        monkeypatch.setenv("PATH", str(tmp_path))

        with pytest.raises(GpgTrustError, match="not found"):
            gpg_executable()

    def test_configured_bare_name_skips_relative_path_entries(
        self, tmp_path, monkeypatch
    ):
        repo = tmp_path / "repo"
        repo.mkdir()
        _git(repo, "init", "-q")
        _git(repo, "config", "gpg.program", "gpg")
        planted = tmp_path / "bin" / "gpg"
        planted.parent.mkdir()
        planted.write_text("#!/bin/sh\nexit 0\n")
        planted.chmod(0o755)
        monkeypatch.chdir(tmp_path)
        real = shutil.which("gpg")
        git = shutil.which("git")
        assert real is not None and git is not None
        monkeypatch.setenv(
            "PATH",
            os.pathsep.join(["bin", str(Path(real).parent), str(Path(git).parent)]),
        )

        assert configured_gpg_program(repo) == os.path.abspath(real)

    def test_configured_bare_name_not_found_is_an_error(self, tmp_path):
        repo = tmp_path / "repo"
        repo.mkdir()
        _git(repo, "init", "-q")
        _git(repo, "config", "gpg.program", "no-such-gpg-program")

        with pytest.raises(GpgTrustError, match="no-such-gpg-program"):
            configured_gpg_program(repo)

    def test_configured_relative_path_is_absolute(self, tmp_path, monkeypatch):
        repo = tmp_path / "repo"
        repo.mkdir()
        _git(repo, "init", "-q")
        _git(repo, "config", "gpg.program", "./gpg-wrapper")
        monkeypatch.chdir(repo)

        assert configured_gpg_program(Path(".")) == str(repo / "gpg-wrapper")

    def test_configured_path_with_alternate_separator_is_relative(
        self, tmp_path, monkeypatch
    ):
        repo = tmp_path / "repo"
        repo.mkdir()
        _git(repo, "init", "-q")
        _git(repo, "config", "gpg.program", "./gpg-wrapper.exe")
        monkeypatch.setattr(os, "sep", "\\")
        monkeypatch.setattr(os, "altsep", "/")
        monkeypatch.setattr(
            "tag_validate.gpg_trust._find_program", lambda _: pytest.fail("bare name")
        )

        assert configured_gpg_program(repo) == str(repo / "gpg-wrapper.exe")

    def test_run_directory_is_top_level_or_bare_repository(self, tmp_path, monkeypatch):
        work = tmp_path / "work"
        (work / "sub").mkdir(parents=True)
        _git(work, "init", "-q")
        bare = tmp_path / "bare.git"
        bare.mkdir()
        _git(bare, "init", "-q", "--bare")
        (bare / "refs" / "tags").mkdir(exist_ok=True)
        # Hosts may set safe.bareRepository=explicit, refusing discovery
        monkeypatch.setenv("GIT_CONFIG_COUNT", "1")
        monkeypatch.setenv("GIT_CONFIG_KEY_0", "safe.bareRepository")
        monkeypatch.setenv("GIT_CONFIG_VALUE_0", "all")

        assert git_run_directory(work / "sub") == work
        assert git_run_directory(bare / "refs" / "tags") == bare / "refs" / "tags"

    def test_unresolved_program_fails_with_permit_missing(self, signer):
        fpr = signer.new_key("unresolved@example.org")
        signer.tag("v1.0.0", fpr)
        _git(signer.repo, "config", "gpg.program", "no-such-gpg-program")

        code, payload = _verify(signer, "v1.0.0", "--permit-missing")

        assert code != 0
        assert payload["success"] is False
        assert any("no-such-gpg-program" in error for error in payload["errors"])

    def test_absent_tag_passes_with_permit_missing(self, signer):
        code, _ = _verify(signer, "v9.9.9", "--permit-missing")

        assert code == 0

    @pytest.mark.skipif(
        shutil.which("ssh-keygen") is None, reason="ssh-keygen is unavailable"
    )
    @pytest.mark.asyncio
    async def test_ssh_tag_needs_no_openpgp_program(self, signer, tmp_path):
        # Git verifies an SSH signature without gpg.program, so an
        # unavailable one must not fail the tag.
        key = tmp_path / "id_ed25519"
        subprocess.run(
            ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)],
            check=True,
            capture_output=True,
        )
        _git(signer.repo, "config", "gpg.format", "ssh")
        _git(signer.repo, "config", "user.signingkey", str(key))
        _git(signer.repo, "tag", "-s", "v1.0.0", "-m", "Release")
        _git(signer.repo, "config", "gpg.program", "no-such-gpg-program")

        info = await SignatureDetector(signer.repo).detect_signature("v1.0.0")

        assert info.type == "ssh"
        assert info.signing_key_type == "ed25519"

    @pytest.mark.asyncio
    async def test_default_program_skips_relative_path_entries(
        self, signer, default_home, monkeypatch
    ):
        # With no gpg.program set, git would find gpg on a relative PATH
        # entry that the key listing skips; both must run the same gpg.
        fpr = signer.new_key("default-program@example.org", algo="rsa3072")
        _gpg(
            default_home,
            "--import",
            stdin=_gpg(signer.home, "--armor", "--export", fpr),
        )
        signer.tag("v1.0.0", fpr)
        marker = signer.repo / "planted-ran"
        planted = signer.repo / "bin" / "gpg"
        planted.parent.mkdir()
        planted.write_text(f'#!/bin/sh\ntouch {marker}\nexec {gpg_executable()} "$@"\n')
        planted.chmod(0o700)
        monkeypatch.chdir(signer.repo)
        monkeypatch.setenv("PATH", os.pathsep.join(["bin", os.environ["PATH"]]))

        info = await SignatureDetector(signer.repo).detect_signature("v1.0.0")

        assert not marker.exists()
        assert info.type == "gpg"
        assert info.verified is True
        assert info.signing_key_bits == 3072


class TestKeyFileChecks:
    """The trusted key file must hold public keys only."""

    def test_rejects_secret_key(self, signer, tmp_path):
        fpr = signer.new_key("secret@example.org")
        secret = tmp_path / "secret.asc"
        secret.write_text(_gpg(signer.home, "--armor", "--export-secret-keys", fpr))
        with pytest.raises(GpgTrustError, match="secret key"):
            inspect_key_file(secret)

    def test_rejects_file_without_public_key(self, tmp_path):
        empty = tmp_path / "empty.asc"
        empty.write_text("not a key\n")
        with pytest.raises(GpgTrustError, match="no public key"):
            inspect_key_file(empty)

    def test_cli_rejects_bad_inputs(self, signer, tmp_path):
        fpr = signer.new_key("cli@example.org")
        keys = signer.export(tmp_path / "keys.asc", fpr)
        signer.tag("v1.0.0", fpr)
        code, _ = _verify(
            signer, "v1.0.0", "--trusted-gpg-keys", str(tmp_path / "missing.asc")
        )
        assert code == EXIT_INVALID_INPUT
        code, _ = _verify(
            signer,
            "v1.0.0",
            "--trusted-gpg-keys",
            str(keys),
            "--require-fingerprint",
            fpr[-16:],
        )
        assert code == EXIT_INVALID_INPUT


class TestSuppliedKeys:
    """Verification against supplied keys and a pinned fingerprint."""

    def test_primary_key_signature_matches_pin(self, signer, tmp_path, default_home):
        fpr = signer.new_key("release@example.org")
        keys = signer.export(tmp_path / "keys.asc", fpr)
        signer.tag("v1.0.0", fpr)
        before = _keyring_listing(default_home)

        code, output = _verify(
            signer,
            "v1.0.0",
            "--trusted-gpg-keys",
            str(keys),
            "--require-fingerprint",
            fpr.lower(),
        )

        assert code == 0, output
        details = output["signature_details"]
        assert details["primary_fingerprint"] == fpr
        assert details["key_source"] == "supplied"
        assert details["key_expired"] is False
        assert _keyring_listing(default_home) == before

    def test_subkey_signature_matches_primary_pin(self, signer, tmp_path):
        fpr = signer.new_key("sub@example.org")
        subkey = signer.add_subkey(fpr)
        keys = signer.export(tmp_path / "keys.asc", fpr)
        signer.tag("v1.0.0", subkey)

        code, output = _verify(
            signer,
            "v1.0.0",
            "--trusted-gpg-keys",
            str(keys),
            "--require-fingerprint",
            fpr,
        )

        assert code == 0, output
        assert output["signature_details"]["primary_fingerprint"] == fpr
        assert output["signature_details"]["fingerprint"] == subkey

    def test_fingerprint_mismatch_fails(self, signer, tmp_path):
        fpr = signer.new_key("release@example.org")
        other = signer.new_key("other@example.org")
        keys = signer.export(tmp_path / "keys.asc", fpr, other)
        signer.tag("v1.0.0", fpr)

        code, output = _verify(
            signer,
            "v1.0.0",
            "--trusted-gpg-keys",
            str(keys),
            "--require-fingerprint",
            other,
        )

        assert code == 1
        assert any("does not match any pinned" in e for e in output["errors"])

    def test_key_only_in_default_keyring_is_not_used(
        self, signer, tmp_path, default_home
    ):
        fpr = signer.new_key("release@example.org")
        other = signer.new_key("other@example.org")
        _gpg(
            default_home,
            "--import",
            stdin=_gpg(signer.home, "--armor", "--export", fpr),
        )
        keys = signer.export(tmp_path / "keys.asc", other)
        signer.tag("v1.0.0", fpr)

        code, output = _verify(
            signer, "v1.0.0", "--trusted-gpg-keys", str(keys), "--require-signed", "gpg"
        )

        assert code == 1
        assert output["signature_type"] == "gpg-unverifiable"

    def test_configured_gpg_program_cannot_reach_default_keyring(
        self, signer, tmp_path, default_home
    ):
        fpr = signer.new_key("release@example.org")
        other = signer.new_key("other@example.org")
        _gpg(
            default_home,
            "--import",
            stdin=_gpg(signer.home, "--armor", "--export", fpr),
        )
        keys = signer.export(tmp_path / "keys.asc", other)
        signer.tag("v1.0.0", fpr)
        wrapper = tmp_path / "gpg-wrapper"
        wrapper.write_text(f'#!/bin/sh\nexec gpg --homedir "{default_home}" "$@"\n')
        wrapper.chmod(0o700)
        for setting in ("gpg.program", "gpg.openpgp.program"):
            _git(signer.repo, "config", setting, str(wrapper))

        code, output = _verify(
            signer,
            "v1.0.0",
            "--trusted-gpg-keys",
            str(keys),
            "--require-fingerprint",
            fpr,
        )

        assert code == 1
        assert output["signature_type"] == "gpg-unverifiable"

    def test_default_keyring_still_used_without_supplied_keys(
        self, signer, default_home
    ):
        fpr = signer.new_key("release@example.org")
        _gpg(
            default_home,
            "--import",
            stdin=_gpg(signer.home, "--armor", "--export", fpr),
        )
        signer.tag("v1.0.0", fpr)

        code, output = _verify(signer, "v1.0.0", "--require-fingerprint", fpr)

        assert code == 0, output
        assert output["signature_details"]["key_source"] == "keyring"

    def test_key_fields_reported_only_on_request(
        self, signer, default_home, monkeypatch
    ):
        fpr = signer.new_key("release@example.org")
        subkey = signer.add_subkey(fpr)
        _gpg(
            default_home,
            "--import",
            stdin=_gpg(signer.home, "--armor", "--export", fpr),
        )
        signer.tag("v1.0.0", subkey)

        code, output = _verify(signer, "v1.0.0")

        assert code == 0, output
        assert set(output["signature_details"]) == {
            "signer_email",
            "key_id",
            "fingerprint",
            "signing_key_type",
            "signing_key_bits",
            "signing_hash",
        }

        monkeypatch.setenv("TAG_VALIDATE_GPG_KEY_DETAILS", "true")
        code, output = _verify(signer, "v1.0.0")

        assert code == 0, output
        assert output["signature_details"]["primary_fingerprint"] == fpr
        assert output["signature_details"]["key_source"] == "keyring"
        assert output["signature_details"]["key_expired"] is False

    def test_unsigned_and_lightweight_tags_fail_pin(self, signer):
        fpr = "89B02864103FDF27E3069BD2BBD9040D7B3B22EB"
        _git(signer.repo, "tag", "light")
        _git(signer.repo, "tag", "-a", "-m", "Unsigned", "unsigned")

        for tag in ("light", "unsigned"):
            code, output = _verify(signer, tag, "--require-fingerprint", fpr)
            assert code == 1, tag
            assert any("pinned key" in e for e in output["errors"]), output


class TestKeyState:
    """Expired and revoked signing keys."""

    def _expired_key_tag(self, signer, tmp_path, sign_at: str) -> tuple[str, Path]:
        fpr = signer.new_key("old@example.org")
        signer.tag("v1.0.0", fpr, at=sign_at)
        signer.set_expiry(fpr, "2020-09-01", at=PAST)
        return fpr, signer.export(tmp_path / "keys.asc", fpr)

    def test_expired_key_fails_by_default(self, signer, tmp_path):
        fpr, keys = self._expired_key_tag(signer, tmp_path, SIGNED)

        code, output = _verify(
            signer,
            "v1.0.0",
            "--trusted-gpg-keys",
            str(keys),
            "--require-fingerprint",
            fpr,
        )

        assert code == 1
        assert any("permit_expired_key is not set" in e for e in output["errors"])

    def test_expired_key_passes_when_permitted(self, signer, tmp_path, monkeypatch):
        fpr, keys = self._expired_key_tag(signer, tmp_path, SIGNED)
        monkeypatch.setenv("GITHUB_ACTIONS", "true")

        result = runner.invoke(
            app,
            [
                "verify",
                "v1.0.0",
                "--path",
                str(signer.repo),
                "--json",
                "--trusted-gpg-keys",
                str(keys),
                "--require-fingerprint",
                fpr,
                "--permit-expired-key",
            ],
        )
        output = json.loads(result.stdout)

        assert result.exit_code == 0, output
        assert output["signature_details"]["key_expired"] is True
        assert output["signature_details"]["signer_email"] == "old@example.org"
        assert any("permit_expired_key" in w for w in output["warnings"])
        assert f"::warning::GPG signing key {fpr} expired" in result.stderr

    def test_signature_after_expiry_fails_when_permitted(self, signer, tmp_path):
        fpr, keys = self._expired_key_tag(signer, tmp_path, LATER)

        code, output = _verify(
            signer,
            "v1.0.0",
            "--trusted-gpg-keys",
            str(keys),
            "--require-fingerprint",
            fpr,
            "--permit-expired-key",
        )

        assert code == 1
        assert any("not made before" in e for e in output["errors"])

    @pytest.mark.parametrize("permit", [False, True])
    def test_expired_signature_fails(self, signer, tmp_path, permit):
        fpr = signer.new_key("sigexp@example.org")
        signer.tag("v1.0.0", fpr, sig_expire="1d")
        keys = signer.export(tmp_path / "keys.asc", fpr)
        permit_args = ["--permit-expired-key"] if permit else []

        code, output = _verify(
            signer,
            "v1.0.0",
            "--trusted-gpg-keys",
            str(keys),
            "--require-fingerprint",
            fpr,
            *permit_args,
        )

        assert code == 1
        assert output["signature_verified"] is False
        assert output["signature_type"] == "invalid"
        assert any("signature has expired" in e for e in output["errors"])

    def test_revoked_key_fails_even_when_permitted(self, signer, tmp_path):
        fpr = signer.new_key("revoked@example.org")
        signer.tag("v1.0.0", fpr)
        signer.revoke(fpr)
        keys = signer.export(tmp_path / "keys.asc", fpr)

        code, output = _verify(
            signer,
            "v1.0.0",
            "--trusted-gpg-keys",
            str(keys),
            "--require-fingerprint",
            fpr,
            "--permit-expired-key",
        )

        assert code == 1
        assert any("revoked" in e for e in output["errors"])

    @pytest.mark.parametrize("expires_first", ["primary", "subkey"])
    def test_subkey_signature_uses_earlier_expiry(
        self, signer, tmp_path, expires_first
    ):
        fpr = signer.new_key("subexp@example.org")
        sub = signer.add_subkey(fpr)
        signer.tag("v1.0.0", sub, at=SIGNED)
        signer.tag("v2.0.0", sub, at=LATER)
        signer.set_expiry(
            fpr,
            "2020-09-01",
            at=PAST,
            subkey=sub if expires_first == "subkey" else None,
        )
        keys = signer.export(tmp_path / "keys.asc", fpr)
        pin = ["--trusted-gpg-keys", str(keys), "--require-fingerprint", fpr]

        code, output = _verify(signer, "v1.0.0", *pin)
        assert code == 1, output
        assert any("permit_expired_key is not set" in e for e in output["errors"])

        code, output = _verify(signer, "v1.0.0", *pin, "--permit-expired-key")
        assert code == 0, output
        assert output["signature_details"]["primary_fingerprint"] == fpr
        assert output["signature_details"]["key_expired"] is True

        code, output = _verify(signer, "v2.0.0", *pin, "--permit-expired-key")
        assert code == 1, output
        assert any("not made before" in e for e in output["errors"])

    @pytest.mark.parametrize("state", ["revoked", "expired-signature", "after-expiry"])
    @pytest.mark.parametrize("trusted", [False, True])
    def test_key_state_fails_without_pin(
        self, signer, tmp_path, default_home, state, trusted
    ):
        fpr = signer.new_key("nopin@example.org")
        if state == "expired-signature":
            signer.tag("v1.0.0", fpr, sig_expire="1d")
        elif state == "after-expiry":
            signer.tag("v1.0.0", fpr, at=LATER)
            signer.set_expiry(fpr, "2020-09-01", at=PAST)
        else:
            signer.tag("v1.0.0", fpr)
            signer.revoke(fpr)
        keys = signer.export(tmp_path / "keys.asc", fpr)
        if trusted:
            args = ["--trusted-gpg-keys", str(keys)]
        else:
            _gpg(default_home, "--import", str(keys))
            args = ["--permit-expired-key"]

        code, output = _verify(signer, "v1.0.0", *args)

        named = {
            "revoked": "revoked",
            "expired-signature": "signature has expired",
            "after-expiry": "not made before",
        }[state]
        assert code == 1, output
        assert output["signature_type"] == "invalid"
        assert any(named in e for e in output["errors"]), output

    @pytest.mark.parametrize("trusted", [False, True])
    def test_expired_and_revoked_key_fails_when_permitted(
        self, signer, tmp_path, default_home, trusted
    ):
        fpr = signer.new_key("exprev@example.org")
        signer.tag("v1.0.0", fpr)
        signer.set_expiry(fpr, "2020-09-01", at=PAST)
        signer.revoke(fpr)
        keys = signer.export(tmp_path / "keys.asc", fpr)
        if trusted:
            args = ["--trusted-gpg-keys", str(keys)]
        else:
            # trust-model always makes GnuPG report EXPKEYSIG and no
            # revocation for a key that is both expired and revoked.
            _gpg(default_home, "--import", str(keys))
            (default_home / "gpg.conf").write_text("trust-model always\n")
            args = []

        code, output = _verify(
            signer,
            "v1.0.0",
            *args,
            "--require-fingerprint",
            fpr,
            "--permit-expired-key",
        )

        assert code == 1, output
        assert output["signature_verified"] is False
        assert any("revoked" in e for e in output["errors"]), output

    def test_expiry_read_from_verifying_keyring(self, signer, tmp_path, default_home):
        fpr = signer.new_key("twohomes@example.org")
        signer.tag("v1.0.0", fpr, at=LATER)
        signer.set_expiry(fpr, "2022-01-01", at=PAST)
        _gpg(default_home, "--import", str(signer.export(tmp_path / "late.asc", fpr)))
        signer.set_expiry(fpr, "2020-09-01", at=PAST)
        wrapped = _new_home(tmp_path / "wrapped-gnupg")
        _gpg(wrapped, "--import", str(signer.export(tmp_path / "early.asc", fpr)))
        marker = tmp_path / "wrapper-ran"
        wrapper = tmp_path / "gpg-wrapper"
        wrapper.write_text(
            f'#!/bin/sh\ntouch "{marker}"\n'
            f'GNUPGHOME="{wrapped}" exec "{gpg_executable()}" "$@"\n'
        )
        wrapper.chmod(0o700)
        _git(signer.repo, "config", "gpg.program", str(wrapper))
        pin = ["--require-fingerprint", fpr]

        code, output = _verify(signer, "v1.0.0", *pin)
        assert marker.exists()
        assert code == 1, output
        marker.unlink()

        # The wrapper's keyring says the key expired before the signature;
        # expiry must come from the keyring that verified it, not another.
        code, output = _verify(signer, "v1.0.0", *pin, "--permit-expired-key")
        assert not marker.exists()
        assert code == 0, output
        assert any("2022-01-01" in w for w in output["warnings"]), output
        _kill_agents(wrapped)

    def test_relative_home_names_one_keyring(
        self, signer, tmp_path, default_home, monkeypatch
    ):
        fpr = signer.new_key("relative@example.org")
        signer.tag("v1.0.0", fpr, at=LATER)
        signer.set_expiry(fpr, "2022-01-01", at=PAST)
        caller = tmp_path / "caller"
        caller.mkdir()
        home = _new_home(caller / "rel-gnupg")
        _gpg(home, "--import", str(signer.export(tmp_path / "keys.asc", fpr)))
        monkeypatch.chdir(caller)
        monkeypatch.setenv("GNUPGHOME", "rel-gnupg")

        # The repository holds no "rel-gnupg", so verification must use
        # the caller's home, the one the expiry lookup reads.
        code, output = _verify(
            signer, "v1.0.0", "--require-fingerprint", fpr, "--permit-expired-key"
        )

        assert code == 0, output
        assert output["signature_details"]["key_source"] == "keyring"
        assert any("2022-01-01" in w for w in output["warnings"]), output
        assert not (signer.repo / "rel-gnupg").exists()
        _kill_agents(home)

    def test_expired_key_without_trust_options_needs_no_lookup(
        self, signer, tmp_path, default_home, monkeypatch
    ):
        fpr = signer.new_key("nolookup@example.org")
        signer.tag("v1.0.0", fpr)
        signer.set_expiry(fpr, "2020-09-01", at=PAST)
        _gpg(default_home, "--import", str(signer.export(tmp_path / "keys.asc", fpr)))
        _git(signer.repo, "config", "gpg.program", gpg_executable())
        monkeypatch.setattr("tag_validate.gpg_trust._find_program", lambda _: None)

        code, output = _verify(signer, "v1.0.0")

        assert code == 0, output
        assert output["signature_type"] == "invalid"

    def test_expired_key_named_without_lookup(
        self, signer, tmp_path, default_home, monkeypatch
    ):
        fpr = signer.new_key("nolookup@example.org")
        signer.tag("v1.0.0", fpr, at=SIGNED)
        signer.set_expiry(fpr, "2020-09-01", at=PAST)
        _gpg(default_home, "--import", str(signer.export(tmp_path / "keys.asc", fpr)))
        _git(signer.repo, "config", "gpg.program", gpg_executable())
        monkeypatch.setattr("tag_validate.gpg_trust._find_program", lambda _: None)

        for args in (("--require-signed", "gpg"), ("--require-fingerprint", fpr)):
            code, output = _verify(signer, "v1.0.0", *args)

            assert code == 1, output
            assert any("permit_expired_key is not set" in e for e in output["errors"])
            assert not any("not made before" in e for e in output["errors"]), output

    @pytest.mark.parametrize(
        ("state", "user_id", "named"),
        [
            ("bad", "no signature found", "invalid or corrupted"),
            ("revoked", "ERRSIG BADSIG Release", "revoked"),
        ],
    )
    def test_status_text_in_user_id_is_not_trusted(
        self, signer, tmp_path, state, user_id, named
    ):
        fpr = signer.new_key("spoof@example.org", name=user_id)
        signer.tag("v1.0.0", fpr, tamper=state == "bad")
        if state == "revoked":
            signer.revoke(fpr)
        keys = signer.export(tmp_path / "keys.asc", fpr)

        code, output = _verify(signer, "v1.0.0", "--trusted-gpg-keys", str(keys))

        assert code == 1, output
        assert output["signature_type"] == "invalid", output
        assert any(named in e for e in output["errors"]), output

    def test_key_state_ignored_without_trust_options(
        self, signer, tmp_path, default_home
    ):
        fpr = signer.new_key("legacy@example.org")
        signer.tag("v1.0.0", fpr)
        signer.revoke(fpr)
        keys = signer.export(tmp_path / "keys.asc", fpr)
        _gpg(default_home, "--import", str(keys))

        code, output = _verify(signer, "v1.0.0")

        assert code == 0, output
        assert output["signature_type"] == "invalid"


class TestPinFailsClosed:
    """A pin rejects every signature that is not a verified GPG one."""

    @pytest.mark.parametrize(
        ("sig_type", "verified"),
        [("ssh", True), ("gpg", False), ("gpg-unverifiable", False)],
    )
    def test_non_gpg_or_unverified_signature_fails(self, sig_type, verified):
        config = ValidationConfig(
            require_signed=True,
            require_fingerprints=["89B02864103FDF27E3069BD2BBD9040D7B3B22EB"],
        )
        workflow = ValidationWorkflow(config)
        result = ValidationResult(tag_name="v1.0.0", is_valid=True, config=config)
        info = SignatureInfo(
            type=sig_type,
            verified=verified,
            key_id="BBD9040D7B3B22EB",
            primary_fingerprint="89B02864103FDF27E3069BD2BBD9040D7B3B22EB",
        )

        assert workflow._check_signature_requirements(info, result) is False
        assert any("pinned key" in e for e in result.errors)


class TestSigningFacts:
    """Key type, RSA size and hash are read from real GnuPG signatures."""

    @pytest.mark.asyncio
    async def test_rsa_primary_key(self, signer, default_home):
        fpr = signer.new_key("rsa@example.org", algo="rsa3072")
        _gpg(
            default_home,
            "--import",
            stdin=_gpg(signer.home, "--armor", "--export", fpr),
        )
        signer.tag("v1.0.0", fpr)

        info = await SignatureDetector(signer.repo).detect_signature("v1.0.0")

        assert info.type == "gpg"
        assert info.signing_key_type == "rsa"
        assert info.signing_key_bits == 3072
        assert info.signing_hash in ("sha256", "sha384", "sha512")

    @pytest.mark.asyncio
    async def test_configured_gpg_program_measures_its_own_keyring(
        self, signer, tmp_path
    ):
        # The wrapper reads a keyring the default home does not hold, so
        # the size is known only when the listing runs the same program.
        fpr = signer.new_key("wrapped@example.org", algo="rsa3072")
        keyring = _new_home(tmp_path / "wrapped-gnupg")
        _gpg(keyring, "--import", stdin=_gpg(signer.home, "--armor", "--export", fpr))
        wrapper = tmp_path / "gpg-wrapper"
        wrapper.write_text(
            f'#!/bin/sh\nexec {gpg_executable()} --homedir {keyring} "$@"\n'
        )
        wrapper.chmod(0o700)
        _git(signer.repo, "config", "gpg.program", str(wrapper))
        signer.tag("v1.0.0", fpr)

        try:
            info = await SignatureDetector(signer.repo).detect_signature("v1.0.0")
        finally:
            _kill_agents(keyring)

        assert info.type == "gpg"
        assert info.signing_key_type == "rsa"
        assert info.signing_key_bits == 3072

    @pytest.mark.asyncio
    async def test_relative_gpg_program_in_relative_repo(
        self, signer, tmp_path, monkeypatch
    ):
        # Git runs ./gpg-wrapper from the repository; the listing must run
        # the same file, not a gpg-wrapper looked up on PATH.
        fpr = signer.new_key("relative-wrapper@example.org", algo="rsa3072")
        keyring = _new_home(tmp_path / "wrapped-gnupg")
        _gpg(keyring, "--import", stdin=_gpg(signer.home, "--armor", "--export", fpr))
        wrapper = signer.repo / "gpg-wrapper"
        wrapper.write_text(
            f'#!/bin/sh\nexec {gpg_executable()} --homedir {keyring} "$@"\n'
        )
        wrapper.chmod(0o700)
        _git(signer.repo, "config", "gpg.program", "./gpg-wrapper")
        signer.tag("v1.0.0", fpr)
        monkeypatch.chdir(signer.repo)

        try:
            info = await SignatureDetector(Path(".")).detect_signature("v1.0.0")
        finally:
            _kill_agents(keyring)

        assert info.type == "gpg"
        assert info.signing_key_type == "rsa"
        assert info.signing_key_bits == 3072

    @pytest.mark.asyncio
    async def test_wrapper_relative_keyring_from_outside_repo(
        self, signer, tmp_path, monkeypatch
    ):
        # Git runs the wrapper in the repository, so its ./keyring is the
        # repository's; the listing must run there too, not in the
        # caller's directory.
        fpr = signer.new_key("relative-keyring@example.org", algo="rsa3072")
        keyring = _new_home(signer.repo / "keyring")
        _gpg(keyring, "--import", stdin=_gpg(signer.home, "--armor", "--export", fpr))
        wrapper = tmp_path / "gpg-wrapper"
        wrapper.write_text(
            f'#!/bin/sh\nexec {gpg_executable()} --homedir ./keyring "$@"\n'
        )
        wrapper.chmod(0o700)
        _git(signer.repo, "config", "gpg.program", str(wrapper))
        signer.tag("v1.0.0", fpr)
        outside = tmp_path / "elsewhere"
        outside.mkdir()
        monkeypatch.chdir(outside)

        try:
            info = await SignatureDetector(signer.repo).detect_signature("v1.0.0")
        finally:
            _kill_agents(keyring)

        assert info.type == "gpg"
        assert info.verified is True
        assert info.signing_key_type == "rsa"
        assert info.signing_key_bits == 3072

    def test_relative_gpg_program_from_worktree_subdirectory(
        self, signer, tmp_path, monkeypatch
    ):
        # Git runs ./gpg-wrapper from the work tree's top level, so the
        # CLI started in a subdirectory must resolve it there too.
        fpr = signer.new_key("nested-wrapper@example.org", algo="rsa3072")
        keyring = _new_home(tmp_path / "wrapped-gnupg")
        _gpg(keyring, "--import", stdin=_gpg(signer.home, "--armor", "--export", fpr))
        wrapper = signer.repo / "gpg-wrapper"
        wrapper.write_text(
            f'#!/bin/sh\nexec {gpg_executable()} --homedir {keyring} "$@"\n'
        )
        wrapper.chmod(0o700)
        _git(signer.repo, "config", "gpg.program", "./gpg-wrapper")
        signer.tag("v1.0.0", fpr)
        nested = signer.repo / "sub" / "deep"
        nested.mkdir(parents=True)
        monkeypatch.chdir(nested)

        try:
            result = runner.invoke(
                app,
                [
                    "verify",
                    "v1.0.0",
                    "--path",
                    ".",
                    "--json",
                    "--require-signed",
                    "gpg",
                    "--require-key-type",
                    "any",
                    "--require-rsa-bits",
                    "0",
                    "--require-hash",
                    "any",
                ],
            )
        finally:
            _kill_agents(keyring)

        output = json.loads(result.stdout)
        assert result.exit_code == 0, output
        assert output["signature_type"] == "gpg"

    @pytest.mark.asyncio
    async def test_wrapper_relative_keyring_from_worktree_subdirectory(
        self, signer, tmp_path, monkeypatch
    ):
        # The wrapper's ./keyring is at the top level, where git runs it.
        fpr = signer.new_key("nested-keyring@example.org", algo="rsa3072")
        keyring = _new_home(signer.repo / "keyring")
        _gpg(keyring, "--import", stdin=_gpg(signer.home, "--armor", "--export", fpr))
        wrapper = tmp_path / "gpg-wrapper"
        wrapper.write_text(
            f'#!/bin/sh\nexec {gpg_executable()} --homedir ./keyring "$@"\n'
        )
        wrapper.chmod(0o700)
        _git(signer.repo, "config", "gpg.program", str(wrapper))
        signer.tag("v1.0.0", fpr)
        nested = signer.repo / "sub"
        nested.mkdir()
        monkeypatch.chdir(nested)

        try:
            info = await SignatureDetector(Path(".")).detect_signature("v1.0.0")
        finally:
            _kill_agents(keyring)

        assert info.type == "gpg"
        assert info.verified is True
        assert info.signing_key_bits == 3072

    @pytest.mark.asyncio
    async def test_relative_gnupghome_names_one_keyring(
        self, signer, default_home, tmp_path, monkeypatch
    ):
        fpr = signer.new_key("relative@example.org", algo="rsa3072")
        _gpg(
            default_home,
            "--import",
            stdin=_gpg(signer.home, "--armor", "--export", fpr),
        )
        signer.tag("v1.0.0", fpr)
        monkeypatch.chdir(tmp_path)
        monkeypatch.setenv("GNUPGHOME", default_home.name)

        info = await SignatureDetector(signer.repo).detect_signature("v1.0.0")

        assert info.type == "gpg"
        assert info.signing_key_bits == 3072

    @pytest.mark.asyncio
    async def test_ecdsa_subkey_from_supplied_keys(self, signer, tmp_path):
        fpr = signer.new_key("ec@example.org", algo="rsa3072")
        subkey = signer.add_subkey(fpr, algo="nistp384")
        keys = signer.export(tmp_path / "keys.asc", fpr)
        signer.tag("v1.0.0", subkey)

        info = await SignatureDetector(signer.repo).detect_signature(
            "v1.0.0", trusted_gpg_keys=keys
        )

        assert info.type == "gpg"
        assert info.signing_key_type == "ecdsa-p384"
        assert info.signing_key_bits is None

    @pytest.mark.asyncio
    async def test_unverifiable_signature_reports_algorithm_only(self, signer):
        fpr = signer.new_key("missing@example.org", algo="rsa3072")
        signer.tag("v1.0.0", fpr)

        info = await SignatureDetector(signer.repo).detect_signature("v1.0.0")

        assert info.type == "gpg-unverifiable"
        assert info.signing_key_type == "rsa"
        assert info.signing_key_bits is None

    def test_cli_enforces_opt_in_cnsa_policy(self, signer, default_home):
        fpr = signer.new_key("policy@example.org")
        _gpg(
            default_home,
            "--import",
            stdin=_gpg(signer.home, "--armor", "--export", fpr),
        )
        signer.tag("v1.0.0", fpr)

        unchanged, _ = _verify(signer, "v1.0.0", "--require-signed", "gpg")
        refused, output = _verify(
            signer,
            "v1.0.0",
            "--require-signed",
            "gpg",
            "--require-cnsa-compliance",
            "true",
        )
        accepted, _ = _verify(
            signer,
            "v1.0.0",
            "--require-signed",
            "gpg",
            "--require-key-type",
            "ANY",
            "--require-hash",
            "any",
        )

        assert unchanged == 0
        assert refused == 1
        assert any("require_key_type" in e for e in output["errors"])
        assert output["signature_details"]["signing_key_type"] == "ed25519"
        assert output["signature_details"]["signing_key_bits"] is None
        assert accepted == 0
