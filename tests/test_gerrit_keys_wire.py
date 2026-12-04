# SPDX-FileCopyrightText: 2026 The Linux Foundation
# SPDX-License-Identifier: Apache-2.0

"""
Wire-level tests for the Gerrit REST transport behind GerritKeysClient.

These drive the real client, with its real REST library, through a
transport stubbed at the Requests layer: no network, and no mock of the
library's constructor. They pin what goes on the wire (URLs, the
Authorization header) and how each response comes back (decoded data,
shape checks, and the Gerrit errors and CLI exit codes each HTTP status
maps to), so the REST library can change underneath without the
client's behaviour moving.
"""

import base64
import json
import re
from collections.abc import Awaitable, Callable, Iterator
from typing import Any, cast

import pytest
import responses
import typer
from requests import PreparedRequest

from tag_validate.cli_runtime import EXIT_AUTH_FAILED, EXIT_MISSING_CREDENTIALS
from tag_validate.cli_verify_output import exit_for_result
from tag_validate.gerrit_keys import (
    GerritAuthError,
    GerritInvalidCredentialsError,
    GerritKeysClient,
    GerritMissingCredentialsError,
    GerritServerError,
)
from tag_validate.models import SignatureInfo, ValidationConfig, ValidationResult
from tag_validate.workflow import ValidationWorkflow

HOST = "gerrit.example.org"
USERNAME = "jdoe"
PASSWORD = "not-a-real-http-password"
EMAIL = "jdoe@example.org"
ACCOUNT_ID = 7

GUARD = ")]}'\n"
JSON_HEADERS = {"Content-Type": "application/json; charset=UTF-8"}

# The order in which the client probes deployment paths.
DEPLOYMENT_PATHS = ["/r", "/infra", "", "/gerrit"]

SSH_KEY = {
    "seq": 1,
    "ssh_public_key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAbcdefghijklmnop jdoe",
    "algorithm": "ssh-ed25519",
    "comment": "jdoe",
    "valid": True,
}
GPG_KEYS = {
    "ABCD1234EFGH5678": {
        "fingerprint": "1234567890ABCDEF1234567890ABCDEF12345678",
        "user_ids": [f"John Doe <{EMAIL}>"],
        "key": "-----BEGIN PGP PUBLIC KEY BLOCK-----",
        "status": "TRUSTED",
        "problems": [],
    }
}
ACCOUNT = {
    "_account_id": ACCOUNT_ID,
    "name": "John Doe",
    "email": EMAIL,
    "username": USERNAME,
}


def _guarded(payload: Any, guard: str = GUARD) -> str:
    """Encode a payload the way Gerrit does, behind its XSSI guard."""
    return guard + json.dumps(payload)


def _api_base(deployment: str, authenticated: bool) -> str:
    """Return the REST base URL expected for a deployment path."""
    suffix = "/a" if authenticated else ""
    return f"https://{HOST}{deployment}{suffix}"


class FakeGerrit:
    """Answers GET requests from a table keyed by full URL; others are 404."""

    def __init__(self, mock: responses.RequestsMock, deployment: str | None = "/r"):
        self.mock = mock
        self.routes: dict[str, tuple[int, dict[str, str], str]] = {}
        mock.add_callback(
            responses.GET,
            re.compile(rf"https://{re.escape(HOST)}/.*"),
            callback=self._respond,
            content_type=None,
        )
        if deployment is not None:
            self.route(
                f"https://{HOST}{deployment}/projects/?d",
                body=_guarded({"All-Projects": {"id": "All-Projects"}}),
            )

    def route(
        self,
        url: str,
        status: int = 200,
        body: str = "",
        headers: dict[str, str] | None = None,
    ) -> None:
        """Serve a canned response for one URL."""
        self.routes[url] = (
            status,
            JSON_HEADERS if headers is None else headers,
            body,
        )

    def api(self, endpoint: str, status: int = 200, body: str = "") -> str:
        """Serve an authenticated /r endpoint; return its full URL."""
        url = f"{_api_base('/r', True)}{endpoint}"
        self.route(url, status, body)
        return url

    def _respond(self, request: PreparedRequest) -> tuple[int, dict[str, str], str]:
        return self.routes.get(
            str(request.url), (404, {"Content-Type": "text/plain"}, "Not found")
        )

    @property
    def requests(self) -> list[PreparedRequest]:
        """Every request the client sent, in order."""
        return [call.request for call in self.mock.calls]

    def requests_to(self, url: str) -> list[PreparedRequest]:
        """Every request the client sent to one URL."""
        return [r for r in self.requests if r.url == url]


@pytest.fixture(autouse=True)
def _no_ambient_credentials(monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep credentials from the runner's environment out of the client."""
    monkeypatch.delenv("GERRIT_USERNAME", raising=False)
    monkeypatch.delenv("GERRIT_PASSWORD", raising=False)
    # resolve_gerrit_credentials reads this pair even with use_netrc=False.
    monkeypatch.delenv("GERRIT_HTTP_USER", raising=False)
    monkeypatch.delenv("GERRIT_HTTP_PASSWORD", raising=False)


@pytest.fixture
def mock_http() -> Iterator[responses.RequestsMock]:
    """Stub the Requests transport; any unrouted URL answers 404."""
    with responses.RequestsMock(assert_all_requests_are_fired=False) as mock:
        yield mock


@pytest.fixture
def gerrit(mock_http: responses.RequestsMock) -> FakeGerrit:
    """A Gerrit server deployed under /r."""
    return FakeGerrit(mock_http)


def _client(authenticated: bool = True) -> GerritKeysClient:
    return GerritKeysClient(
        server=HOST,
        username=USERNAME if authenticated else None,
        password=PASSWORD if authenticated else None,
        use_netrc=False,
    )


class TestRequestUrls:
    """The URL requested for each deployment path, with and without auth."""

    @pytest.mark.parametrize("authenticated", [False, True])
    @pytest.mark.parametrize("deployment", DEPLOYMENT_PATHS)
    async def test_api_url_follows_discovered_deployment(
        self,
        mock_http: responses.RequestsMock,
        deployment: str,
        authenticated: bool,
    ) -> None:
        """One /a after the deployment path when authenticated, none otherwise."""
        gerrit = FakeGerrit(mock_http, deployment)
        url = f"{_api_base(deployment, authenticated)}/accounts/7/sshkeys"
        gerrit.route(url, body=_guarded([SSH_KEY]))

        async with _client(authenticated) as client:
            keys = await client.get_account_ssh_keys(ACCOUNT_ID)

        assert [k.seq for k in keys] == [1]
        probes = DEPLOYMENT_PATHS[: DEPLOYMENT_PATHS.index(deployment) + 1]
        assert [r.url for r in gerrit.requests] == [
            *(f"https://{HOST}{p}/projects/?d" for p in probes),
            url,
        ]

    @pytest.mark.parametrize("authenticated", [False, True])
    async def test_undiscovered_server_defaults_to_r(
        self, mock_http: responses.RequestsMock, authenticated: bool
    ) -> None:
        """When no probe answers, requests go to /r."""
        gerrit = FakeGerrit(mock_http, deployment=None)
        url = f"{_api_base('/r', authenticated)}/accounts/7/gpgkeys"
        gerrit.route(url, body=_guarded(GPG_KEYS))

        async with _client(authenticated) as client:
            keys = await client.get_account_gpg_keys(ACCOUNT_ID)

        assert [k.id for k in keys] == ["ABCD1234EFGH5678"]
        assert [r.url for r in gerrit.requests] == [
            *(f"https://{HOST}{p}/projects/?d" for p in DEPLOYMENT_PATHS),
            url,
        ]

    async def test_query_string_reaches_the_server_intact(
        self, gerrit: FakeGerrit
    ) -> None:
        """Account queries and option flags are sent as written."""
        query = gerrit.api(f"/accounts/?q=email:{EMAIL}", body=_guarded([ACCOUNT]))
        details = gerrit.api("/accounts/7?o=DETAILS", body=_guarded(ACCOUNT))

        async with _client() as client:
            account = await client.lookup_account_by_email(EMAIL)

        assert account is not None
        assert (account.account_id, account.username) == (ACCOUNT_ID, USERNAME)
        assert [r.url for r in gerrit.requests[-2:]] == [query, details]


class TestAuthorization:
    """Credentials reach the named host in a Basic header, and only there."""

    async def test_authenticated_requests_send_basic_auth(
        self, gerrit: FakeGerrit
    ) -> None:
        url = gerrit.api("/accounts/7/sshkeys", body=_guarded([]))
        expected = base64.b64encode(f"{USERNAME}:{PASSWORD}".encode()).decode()

        async with _client() as client:
            await client.get_account_ssh_keys(ACCOUNT_ID)

        (request,) = gerrit.requests_to(url)
        assert request.headers["Authorization"] == f"Basic {expected}"

    async def test_discovery_probes_are_anonymous(self, gerrit: FakeGerrit) -> None:
        async with _client():
            pass

        assert gerrit.requests
        assert all("Authorization" not in r.headers for r in gerrit.requests)

    async def test_anonymous_requests_send_no_authorization(
        self, mock_http: responses.RequestsMock
    ) -> None:
        gerrit = FakeGerrit(mock_http)
        gerrit.route(f"{_api_base('/r', False)}/accounts/7/sshkeys", body=_guarded([]))

        async with _client(authenticated=False) as client:
            await client.get_account_ssh_keys(ACCOUNT_ID)

        assert all("Authorization" not in r.headers for r in gerrit.requests)

    async def test_password_stays_out_of_urls_and_errors(
        self, gerrit: FakeGerrit
    ) -> None:
        gerrit.api("/accounts/7/sshkeys", status=500)

        async with _client() as client:
            with pytest.raises(GerritServerError) as excinfo:
                await client.get_account_ssh_keys(ACCOUNT_ID)
            assert PASSWORD not in repr(client)

        assert PASSWORD not in str(excinfo.value)
        assert all(PASSWORD not in str(r.url) for r in gerrit.requests)


class TestTimeout:
    """The client's timeout bounds every request it sends."""

    @pytest.mark.xfail(strict=True, reason="pygerrit2 ignores the client timeout")
    async def test_requests_carry_the_client_timeout(self, gerrit: FakeGerrit) -> None:
        gerrit.api("/accounts/7/sshkeys", body=_guarded([]))

        async with GerritKeysClient(
            server=HOST,
            username=USERNAME,
            password=PASSWORD,
            timeout=12.5,
            use_netrc=False,
        ) as client:
            await client.get_account_ssh_keys(ACCOUNT_ID)

        # responses records the keyword arguments each request was sent with.
        timeouts = {
            cast(Any, c.request).req_kwargs["timeout"] for c in gerrit.mock.calls
        }
        assert len(gerrit.mock.calls) > 1
        assert timeouts == {12.5}


class TestResponseDecoding:
    """Gerrit's XSSI guard is stripped; anything else must not pass as data."""

    async def test_guarded_list_and_dict_are_decoded(self, gerrit: FakeGerrit) -> None:
        gerrit.api("/accounts/7/sshkeys", body=_guarded([SSH_KEY]))
        gerrit.api("/accounts/7/gpgkeys", body=_guarded(GPG_KEYS))

        async with _client() as client:
            ssh_keys = await client.get_account_ssh_keys(ACCOUNT_ID)
            gpg_keys = await client.get_account_gpg_keys(ACCOUNT_ID)

        assert [k.ssh_public_key for k in ssh_keys] == [SSH_KEY["ssh_public_key"]]
        assert [k.fingerprint for k in gpg_keys] == [
            GPG_KEYS["ABCD1234EFGH5678"]["fingerprint"]
        ]

    async def test_crlf_guard_is_rejected(self, gerrit: FakeGerrit) -> None:
        """A guard ended by CR LF is not Gerrit's guard, so it is not decoded."""
        gerrit.api("/accounts/7/sshkeys", body=_guarded([SSH_KEY], ")]}'\r\n"))

        async with _client() as client:
            with pytest.raises(GerritServerError) as excinfo:
                await client.get_account_ssh_keys(ACCOUNT_ID)

        assert not isinstance(excinfo.value, GerritAuthError)

    @pytest.mark.parametrize(
        ("endpoint", "call", "empty"),
        [
            ("/accounts/7/sshkeys", lambda c: c.get_account_ssh_keys(7), []),
            ("/accounts/7/gpgkeys", lambda c: c.get_account_gpg_keys(7), []),
            ("/accounts/7?o=DETAILS", lambda c: c.get_account_details(7), None),
            (
                f"/accounts/?q=email:{EMAIL}",
                lambda c: c.lookup_account_by_email(EMAIL),
                None,
            ),
        ],
    )
    async def test_non_json_page_is_not_taken_for_data(
        self,
        gerrit: FakeGerrit,
        endpoint: str,
        call: Callable[[GerritKeysClient], Awaitable[Any]],
        empty: Any,
    ) -> None:
        """An HTML sign-in page served with 200 yields no keys or account."""
        gerrit.route(
            f"{_api_base('/r', True)}{endpoint}",
            body="<html><body>Sign in</body></html>",
            headers={"Content-Type": "text/html; charset=UTF-8"},
        )

        async with _client() as client:
            assert await call(client) == empty


CALLERS: dict[str, tuple[str, Callable[[GerritKeysClient], Awaitable[Any]]]] = {
    "account-details": (
        "/accounts/7?o=DETAILS",
        lambda c: c.get_account_details(ACCOUNT_ID),
    ),
    "account-query": (
        f"/accounts/?q=email:{EMAIL}",
        lambda c: c.lookup_account_by_email(EMAIL),
    ),
    "ssh-keys": ("/accounts/7/sshkeys", lambda c: c.get_account_ssh_keys(ACCOUNT_ID)),
    "gpg-keys": ("/accounts/7/gpgkeys", lambda c: c.get_account_gpg_keys(ACCOUNT_ID)),
}


class TestStatusMapping:
    """Each HTTP failure maps to the same Gerrit error on every endpoint."""

    @pytest.mark.parametrize(
        ("status", "error"),
        [(401, GerritMissingCredentialsError), (403, GerritInvalidCredentialsError)],
    )
    @pytest.mark.parametrize("caller", CALLERS)
    async def test_auth_failures_raise_credential_errors(
        self,
        gerrit: FakeGerrit,
        caller: str,
        status: int,
        error: type[GerritAuthError],
    ) -> None:
        endpoint, call = CALLERS[caller]
        gerrit.api(endpoint, status=status)

        async with _client() as client:
            with pytest.raises(error) as excinfo:
                await call(client)

        assert excinfo.value.status_code == status

    @pytest.mark.parametrize("status", [404, 429])
    @pytest.mark.parametrize("caller", ["account-query", "ssh-keys", "gpg-keys"])
    async def test_client_errors_raise_server_error(
        self, gerrit: FakeGerrit, caller: str, status: int
    ) -> None:
        endpoint, call = CALLERS[caller]
        url = gerrit.api(endpoint, status=status)

        async with _client() as client:
            with pytest.raises(GerritServerError) as excinfo:
                await call(client)

        assert type(excinfo.value) is GerritServerError
        if status == 404 and caller.endswith("-keys"):
            assert "endpoint not available" in str(excinfo.value)
        else:
            assert f"HTTP error {status}" in str(excinfo.value)
        assert len(gerrit.requests_to(url)) == 1

    async def test_missing_account_is_not_found(self, gerrit: FakeGerrit) -> None:
        gerrit.api("/accounts/7?o=DETAILS", status=404)

        async with _client() as client:
            assert await client.get_account_details(ACCOUNT_ID) is None

    async def test_rate_limited_account_details_raise_server_error(
        self, gerrit: FakeGerrit
    ) -> None:
        gerrit.api("/accounts/7?o=DETAILS", status=429)

        async with _client() as client:
            with pytest.raises(GerritServerError) as excinfo:
                await client.get_account_details(ACCOUNT_ID)

        assert type(excinfo.value) is GerritServerError
        assert "HTTP error 429" in str(excinfo.value)

    @pytest.mark.parametrize("caller", CALLERS)
    async def test_server_errors_are_retried_then_raise_server_error(
        self, gerrit: FakeGerrit, caller: str
    ) -> None:
        endpoint, call = CALLERS[caller]
        url = gerrit.api(endpoint, status=500)

        async with _client() as client:
            with pytest.raises(GerritServerError) as excinfo:
                await call(client)

        assert type(excinfo.value) is GerritServerError
        # One request and five retries.
        assert len(gerrit.requests_to(url)) == 6


class TestVerifyConnection:
    """The pre-flight check against /config/server/version."""

    VERSION = "/config/server/version"

    async def test_success(self, gerrit: FakeGerrit) -> None:
        gerrit.api(self.VERSION, body=_guarded("3.10.1"))

        async with _client() as client:
            assert await client.verify_connection() == (True, None)

    @pytest.mark.parametrize(
        ("authenticated", "status", "expected"),
        [
            (False, 401, "Credentials required"),
            (True, 401, "rejected the provided credentials"),
            (True, 403, "Invalid credentials"),
            (True, 404, "HTTP error 404"),
            (True, 429, "HTTP error 429"),
            (True, 500, "Failed to connect"),
        ],
    )
    async def test_failure_is_described(
        self,
        mock_http: responses.RequestsMock,
        authenticated: bool,
        status: int,
        expected: str,
    ) -> None:
        gerrit = FakeGerrit(mock_http)
        gerrit.route(f"{_api_base('/r', authenticated)}{self.VERSION}", status=status)

        async with _client(authenticated) as client:
            ok, message = await client.verify_connection()

        assert ok is False
        assert message is not None
        assert expected in message


class TestCommandLineExitCodes:
    """Gerrit auth failures reach the command line as exit codes 5 and 6."""

    @pytest.mark.parametrize(
        ("authenticated", "routes", "exit_code"),
        [
            (False, {"/config/server/version": 401}, EXIT_MISSING_CREDENTIALS),
            (True, {"/config/server/version": 401}, EXIT_AUTH_FAILED),
            (True, {"/config/server/version": 403}, EXIT_AUTH_FAILED),
            (
                True,
                {"/config/server/version": 200, f"/accounts/?q=email:{EMAIL}": 401},
                EXIT_MISSING_CREDENTIALS,
            ),
            (
                True,
                {"/config/server/version": 200, f"/accounts/?q=email:{EMAIL}": 403},
                EXIT_AUTH_FAILED,
            ),
            (
                True,
                {
                    "/config/server/version": 200,
                    f"/accounts/?q=email:{EMAIL}": 200,
                    "/accounts/7?o=DETAILS": 200,
                    "/accounts/7/sshkeys": 403,
                },
                EXIT_AUTH_FAILED,
            ),
        ],
    )
    async def test_exit_code(
        self,
        mock_http: responses.RequestsMock,
        authenticated: bool,
        routes: dict[str, int],
        exit_code: int,
    ) -> None:
        gerrit = FakeGerrit(mock_http)
        bodies = {
            "/config/server/version": _guarded("3.10.1"),
            f"/accounts/?q=email:{EMAIL}": _guarded([ACCOUNT]),
            "/accounts/7?o=DETAILS": _guarded(ACCOUNT),
        }
        for endpoint, status in routes.items():
            gerrit.route(
                f"{_api_base('/r', authenticated)}{endpoint}",
                status=status,
                body=bodies.get(endpoint, "") if status == 200 else "",
            )

        workflow = ValidationWorkflow(
            ValidationConfig(require_gerrit=True, gerrit_server=HOST),
            gerrit_username=USERNAME if authenticated else None,
            gerrit_password=PASSWORD if authenticated else None,
            use_netrc=False,
        )
        result = ValidationResult(tag_name="v1.0.0", config=workflow.config)
        signature = SignatureInfo(
            type="ssh",
            verified=True,
            signer_email=EMAIL,
            fingerprint="SHA256:nThbg6kXUpJWGl7E1IGOCspRomTxdCARLviKw6E5SY8",
        )

        await workflow._verify_gerrit_key_step(result, signature, None)

        with pytest.raises(typer.Exit) as excinfo:
            exit_for_result(result)
        assert excinfo.value.exit_code == exit_code
