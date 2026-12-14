import base64
import datetime as dt
from typing import Any
from unittest import mock
from urllib.parse import parse_qs

import freezegun
import pytest
from django.http import HttpRequest
from django.test import override_settings
from django.test.client import Client, RequestFactory
from joserfc import jwk, jwt

from govuk_onelogin_django.utils import (
    TOKEN_SESSION_KEY,
    OneLoginConfig,
    get_client_id,
    get_client_secret,
    get_oidc_config,
    get_one_login_logout_url,
    get_token,
    validate_token,
)

from .helpers import AnyClientID


@pytest.mark.parametrize(
    "key_id", ["signing-key-1", None, ""], ids=["configured", "unset", "empty"]
)
def test_token_request_signing_key_id(key_id, settings, rf, requests_mock):
    key = jwk.RSAKey.generate_key(2048)
    settings.GOV_UK_ONE_LOGIN_CLIENT_SECRET = base64.b64encode(
        key.as_pem(private=True)
    ).decode()
    settings.GOV_UK_ONE_LOGIN_CLIENT_ID = "test-client"
    if key_id is not None:
        settings.GOV_UK_ONE_LOGIN_KEY_ID = key_id

    request = rf.get("/")
    request.session = {}
    token_url = "https://provider.example/token"
    endpoint = requests_mock.post(
        token_url, json={"access_token": "test-token", "token_type": "Bearer"}
    )
    with (
        mock.patch(
            "govuk_onelogin_django.utils.get_oidc_config",
            return_value=mock.Mock(token_url=token_url),
        ),
        mock.patch("govuk_onelogin_django.utils.validate_token"),
    ):
        get_token(request, "test-code")

    assertion = parse_qs(endpoint.last_request.text)["client_assertion"][0]
    signed = jwt.decode(
        assertion, jwk.RSAKey.import_key(key.as_pem()), algorithms=["RS256"]
    )
    if key_id:
        assert signed.header["kid"] == key_id
    else:
        assert "kid" not in signed.header


@mock.patch.multiple(
    "govuk_onelogin_django.utils", OneLoginConfig=mock.DEFAULT, autospec=True
)
def test_get_one_login_logout_url(
    db, client: Client, rf: RequestFactory, **mocks: Any
) -> None:
    mocks[
        "OneLoginConfig"
    ].return_value.end_session_url = "https://fake-one.login.gov.uk/logout/"

    request = rf.request()
    request.session = client.session
    request.session[TOKEN_SESSION_KEY] = {"id_token": "FAKE-TOKEN"}
    request.session.save()

    # Test without post logout callback url
    assert get_one_login_logout_url(request) == "https://fake-one.login.gov.uk/logout/"

    # Test with post logout callback url
    expected = "https://fake-one.login.gov.uk/logout/?id_token_hint=FAKE-TOKEN&post_logout_redirect_uri=https%3A%2F%2Fmy-site-post-logout-redirect%2F"
    actual = get_one_login_logout_url(request, "https://my-site-post-logout-redirect/")

    assert expected == actual


class CustomOneLoginConfig(OneLoginConfig):
    pass


def get_one_login_config() -> type[OneLoginConfig]:
    return CustomOneLoginConfig


def get_one_login_client_id(request: HttpRequest) -> str:
    return "custom-test-client-id"


def get_one_login_client_secret(request: HttpRequest) -> str:
    return "custom-test-client-secret"


@override_settings(GOV_UK_ONE_LOGIN_CLIENT_ID="test-client-id")
def test_get_client_id():
    client_id = get_client_id(mock.Mock())
    assert client_id == "test-client-id"


@override_settings(
    GOV_UK_ONE_LOGIN_CLIENT_ID="test-client-id",
    GOV_UK_ONE_LOGIN_GET_CLIENT_CONFIG_PATH="govuk_onelogin_django.tests.test_utils",
)
def test_get_client_id_custom():
    client_id = get_client_id(mock.Mock())
    assert client_id == "custom-test-client-id"


def test_get_oidc_config():
    config_cls = get_oidc_config()
    assert isinstance(config_cls, OneLoginConfig)


@override_settings(
    GOV_UK_ONE_LOGIN_GET_CLIENT_CONFIG_PATH="govuk_onelogin_django.tests.test_utils"
)
def test_get_oidc_config_custom():
    config_cls = get_oidc_config()
    assert isinstance(config_cls, CustomOneLoginConfig)


@override_settings(GOV_UK_ONE_LOGIN_CLIENT_SECRET="test-client-secret")
def test_get_client_secret():
    client_secret = get_client_secret(mock.Mock())
    assert client_secret == "test-client-secret"


@override_settings(
    GOV_UK_ONE_LOGIN_CLIENT_SECRET="test-client-secret",
    GOV_UK_ONE_LOGIN_GET_CLIENT_CONFIG_PATH="govuk_onelogin_django.tests.test_utils",
)
def test_get_client_secret_custom():
    client_secret = get_client_secret(mock.Mock())
    assert client_secret == "custom-test-client-secret"


@mock.patch.multiple(
    "govuk_onelogin_django.utils", OneLoginConfig=mock.DEFAULT, autospec=True
)
def test_validate_token(example_token, example_public_keys, **mocks: Any):
    mock_one_login_config = mocks["OneLoginConfig"]
    mock_one_login_config.return_value.get_public_keys.return_value = (
        example_public_keys
    )
    mock_one_login_config.return_value.issuer = (
        "https://oidc.integration.account.gov.uk/"
    )

    with freezegun.freeze_time(dt.datetime(2026, 9, 22, 15, 10, 31, tzinfo=dt.UTC)):
        example_client_id = AnyClientID()
        example_nonce = "bM3UG3jFq5LMgEwWhzDCAVYr9tz8d5"
        validate_token(example_token, example_client_id, example_nonce)
