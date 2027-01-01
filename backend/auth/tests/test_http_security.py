
"""Permanent HTTP authentication security regression tests."""

import sqlite3
import time

from contextlib import closing
from dataclasses import replace
from http.cookies import SimpleCookie

import pytest

from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient

from starlette.requests import Request
from starlette.responses import JSONResponse

from backend.auth import http_dependencies

from backend.auth.http_config import load_http_auth_config

from backend.auth.http_cookies import (
    CookieSecurityError,
    apply_authentication_headers,
    set_authentication_cookies,
    clear_authentication_cookies,
    get_cookie_configuration,
)

from backend.auth.http_credentials import (
    CredentialExtractionError,
    extract_request_credentials,
)

from backend.auth.http_dependencies import (
    require_authenticated_session,
    require_login_origin,
)

from backend.auth.session_service import (
    IssuedSession,
    SessionIdentity,
    get_public_identity,
)

from backend.auth.startup_service import initialize_application

from backend.auth.admin_provisioning import provision_initial_admin

from backend.auth.authentication_service import login, logout

from backend.auth.user_repository import set_user_active

from backend.auth.token_service import generate_token


PASSWORD = "SyntheticHttpSecurityPassword2026!"

TEST_ENVIRONMENT = {
    "SOC_ENVIRONMENT": "testing",
    "SOC_TRUSTED_ORIGINS": "http://testserver",
}

TRUSTED_ORIGIN = "http://testserver"


# ============================================================
# FIXTURES
# ============================================================


@pytest.fixture
def config():

    return load_http_auth_config(TEST_ENVIRONMENT)


@pytest.fixture
def issued():

    now = int(time.time())

    return IssuedSession(
        session_id=1,
        user_id=1,
        created_at=now,
        expires_at=now + 28800,
        session_token=generate_token(),
        csrf_token=generate_token(),
    )


@pytest.fixture
def response():

    return JSONResponse({"status": "test"})


@pytest.fixture
def security_app(tmp_path):

    database = tmp_path / "http-security.db"

    state = initialize_application(
        db_path=database,
        environ=TEST_ENVIRONMENT,
    )

    user = provision_initial_admin(
        "SecurityAdmin",
        PASSWORD,
        db_path=database,
    )

    session = login(
        "SecurityAdmin",
        PASSWORD,
        db_path=database,
    )

    app = FastAPI()

    app.state.startup_state = state

    app.state.mutation_count = 0

    @app.get("/protected")
    def protected(
        identity: SessionIdentity = Depends(
            require_authenticated_session
        ),
    ):

        return get_public_identity(identity)

    @app.api_route(
        "/protected",
        methods=["POST", "PUT", "PATCH", "DELETE"],
    )
    def mutation(
        identity: SessionIdentity = Depends(
            require_authenticated_session
        ),
    ):

        app.state.mutation_count += 1

        return {
            "user_id": identity.user_id,
            "status": "accepted",
        }

    @app.post("/login-origin")
    def login_origin(
        _: None = Depends(require_login_origin),
    ):

        return {"status": "accepted"}

    with TestClient(app) as client:

        yield {
            "app": app,
            "client": client,
            "database": database,
            "user": user,
            "session": session,
            "headers": {
                "Cookie": (
                    "soc_session="
                    + session.session_token
                ),
                "Origin": TRUSTED_ORIGIN,
                "X-CSRF-Token": session.csrf_token,
            },
        }


def read_cookies(response):

    result = SimpleCookie()

    for value in response.headers.getlist("set-cookie"):

        result.load(value)

    return result


def make_request(headers=(), query=b""):

    return Request({
        "type": "http",
        "method": "POST",
        "scheme": "http",
        "path": "/test",
        "query_string": query,
        "headers": [
            (
                name.lower().encode("ascii"),
                value.encode("ascii")
                if isinstance(value, str)
                else value,
            )
            for name, value in headers
        ],
    })


def read_activity(database, session_id):

    with closing(
        sqlite3.connect(database)
    ) as connection:

        return connection.execute(
            """
            SELECT last_seen_at
            FROM auth_sessions
            WHERE id = ?
            """,
            (session_id,),
        ).fetchone()[0]


# ============================================================
# COOKIE SECURITY
# ============================================================


@pytest.mark.parametrize(
    "environment,origin,secure",
    [
        ("development", "http://localhost:5173", False),
        ("testing", "http://testserver", False),
        ("production", "https://soc.example.com", True),
    ],
)
def test_cookie_security_attributes(
    response,
    issued,
    environment,
    origin,
    secure,
):

    config = load_http_auth_config({
        "SOC_ENVIRONMENT": environment,
        "SOC_TRUSTED_ORIGINS": origin,
    })

    set_authentication_cookies(
        response,
        issued,
        config=config,
    )

    cookies = read_cookies(response)

    assert set(cookies) == {
        "soc_session",
        "soc_csrf",
    }

    assert cookies["soc_session"].value == issued.session_token

    assert cookies["soc_csrf"].value == issued.csrf_token

    assert bool(cookies["soc_session"]["httponly"])

    assert not cookies["soc_csrf"]["httponly"]

    for cookie in cookies.values():

        assert bool(cookie["secure"]) == secure
        assert cookie["samesite"].lower() == "lax"
        assert cookie["path"] == "/"
        assert not cookie["domain"]
        assert 0 < int(cookie["max-age"]) <= 28800

    assert response.headers["cache-control"] == "no-store"
    assert response.headers["pragma"] == "no-cache"

    assert issued.session_token.encode() not in response.body
    assert issued.csrf_token.encode() not in response.body


def test_cookie_lifetime_never_extends_session(
    response,
    issued,
    config,
):

    now = int(time.time())

    aged = replace(
        issued,
        created_at=now - 28700,
        expires_at=now + 100,
    )

    set_authentication_cookies(
        response,
        aged,
        config=config,
    )

    cookies = read_cookies(response)

    assert 0 < int(
        cookies["soc_session"]["max-age"]
    ) <= 100

    assert (
        cookies["soc_session"]["max-age"]
        == cookies["soc_csrf"]["max-age"]
    )


@pytest.mark.parametrize(
    "changes",
    [
        {"session_id": 0},
        {"session_id": True},
        {"user_id": -1},
        {"user_id": False},
        {"session_token": ""},
        {"session_token": "invalid"},
        {"csrf_token": ""},
        {"csrf_token": "invalid"},
        {"created_at": -1},
        {"created_at": True},
        {"expires_at": False},
    ],
)
def test_invalid_session_cookie_issuance(
    response,
    issued,
    config,
    changes,
):

    invalid = replace(issued, **changes)

    with pytest.raises(CookieSecurityError):

        set_authentication_cookies(
            response,
            invalid,
            config=config,
        )

    assert not response.headers.getlist("set-cookie")


@pytest.mark.parametrize(
    "scenario",
    [
        "expired",
        "future",
        "excessive_lifetime",
        "identical_tokens",
    ],
)
def test_invalid_session_lifetime_or_credentials(
    response,
    issued,
    config,
    scenario,
):

    now = int(time.time())

    if scenario == "expired":

        invalid = replace(
            issued,
            created_at=now - 28800,
            expires_at=now,
        )

    elif scenario == "future":

        invalid = replace(
            issued,
            created_at=now + 60,
            expires_at=now + 120,
        )

    elif scenario == "excessive_lifetime":

        invalid = replace(
            issued,
            expires_at=issued.created_at + 28801,
        )

    else:

        invalid = replace(
            issued,
            csrf_token=issued.session_token,
        )

    with pytest.raises(CookieSecurityError):

        set_authentication_cookies(
            response,
            invalid,
            config=config,
        )

    assert not response.headers.getlist("set-cookie")


@pytest.mark.parametrize(
    "environment,origin",
    [
        ("development", "http://localhost:5173"),
        ("testing", "http://testserver"),
        ("production", "https://soc.example.com"),
    ],
)
def test_cookie_deletion(
    response,
    environment,
    origin,
):

    config = load_http_auth_config({
        "SOC_ENVIRONMENT": environment,
        "SOC_TRUSTED_ORIGINS": origin,
    })

    clear_authentication_cookies(
        response,
        config=config,
    )

    cookies = read_cookies(response)

    assert set(cookies) == {
        "soc_session",
        "soc_csrf",
    }

    for cookie in cookies.values():

        assert cookie.value == ""
        assert cookie["max-age"] == "0"
        assert cookie["expires"]
        assert cookie["path"] == "/"
        assert not cookie["domain"]
        assert cookie["samesite"].lower() == "lax"

        assert (
            bool(cookie["secure"])
            == config.secure_cookies
        )

    assert cookies["soc_session"]["httponly"]
    assert not cookies["soc_csrf"]["httponly"]

    assert response.headers["cache-control"] == "no-store"


def test_cache_headers_replace_unsafe_policy(
    response,
    config,
):

    response.headers["Cache-Control"] = "public"

    apply_authentication_headers(
        response,
        config=config,
    )

    assert response.headers["cache-control"] == "no-store"
    assert response.headers["pragma"] == "no-cache"


def test_cookie_configuration_contains_no_credentials(
    config,
    issued,
):

    result = get_cookie_configuration(config)

    assert issued.session_token not in repr(result)
    assert issued.csrf_token not in repr(result)

    assert result["session_idle_timeout"] == 1800
    assert result["session_absolute_timeout"] == 28800


# ============================================================
# CREDENTIAL EXTRACTION
# ============================================================


def test_valid_credentials(config, issued):

    request = make_request([
        (
            "cookie",
            f"theme=dark; soc_session={issued.session_token}",
        ),
        ("x-csrf-token", issued.csrf_token),
        ("origin", TRUSTED_ORIGIN),
    ])

    result = extract_request_credentials(
        request,
        config=config,
    )

    assert result.session_token == issued.session_token
    assert result.csrf_token == issued.csrf_token
    assert result.origin == TRUSTED_ORIGIN

    assert issued.session_token not in repr(result)
    assert issued.csrf_token not in repr(result)


def test_missing_credentials(config):

    result = extract_request_credentials(
        make_request(),
        config=config,
    )

    assert result.session_token is None
    assert result.csrf_token is None
    assert result.origin is None


@pytest.mark.parametrize(
    "source",
    [
        "authorization",
        "query",
        "csrf_cookie",
        "referer",
        "host",
    ],
)
def test_credential_fallback_disabled(
    config,
    issued,
    source,
):

    headers = []
    query = b""

    if source == "authorization":

        headers.append((
            "authorization",
            f"Bearer {issued.session_token}",
        ))

    elif source == "query":

        query = (
            f"soc_session={issued.session_token}"
            f"&csrf_token={issued.csrf_token}"
        ).encode()

    elif source == "csrf_cookie":

        headers.append((
            "cookie",
            f"soc_csrf={issued.csrf_token}",
        ))

    elif source == "referer":

        headers.append((
            "referer",
            TRUSTED_ORIGIN,
        ))

    else:

        headers.append((
            "host",
            "testserver",
        ))

    result = extract_request_credentials(
        make_request(headers, query),
        config=config,
    )

    assert result.session_token is None
    assert result.csrf_token is None
    assert result.origin is None


@pytest.mark.parametrize(
    "scenario",
    [
        "same_cookie_header",
        "separate_cookie_headers",
        "duplicate_csrf",
        "duplicate_origin",
    ],
)
def test_duplicate_credentials_rejected(
    config,
    issued,
    scenario,
):

    cookie = f"soc_session={issued.session_token}"

    if scenario == "same_cookie_header":

        headers = [
            ("cookie", f"{cookie}; {cookie}"),
        ]

    elif scenario == "separate_cookie_headers":

        headers = [
            ("cookie", cookie),
            ("cookie", cookie),
        ]

    elif scenario == "duplicate_csrf":

        headers = [
            ("x-csrf-token", issued.csrf_token),
            ("x-csrf-token", issued.csrf_token),
        ]

    else:

        headers = [
            ("origin", TRUSTED_ORIGIN),
            ("origin", TRUSTED_ORIGIN),
        ]

    with pytest.raises(CredentialExtractionError):

        extract_request_credentials(
            make_request(headers),
            config=config,
        )


@pytest.mark.parametrize(
    "headers",
    [
        [("cookie", "soc_session=")],
        [("cookie", "soc_session")],
        [("cookie", "soc_session=invalid")],
        [("cookie", "soc_session =invalid")],
        [("cookie", b"theme=\xff")],
        [("cookie", b"theme=\x00")],
        [("cookie", "a" * 8193)],
        [("cookie", "theme=dark")] * 17,
        [("cookie", "; ".join(
            f"k{i}=v" for i in range(129)
        ))],
        [("x-csrf-token", "")],
        [("x-csrf-token", "invalid")],
        [("x-csrf-token", "a" * 129)],
        [("x-csrf-token", b"\xff")],
        [("x-csrf-token", b"token\n")],
        [("origin", "")],
        [("origin", "a" * 513)],
        [("origin", b"http://\xff")],
        [("origin", "http://testserver\r")],
    ],
)
def test_malformed_headers_rejected(config, headers):

    with pytest.raises(CredentialExtractionError):

        extract_request_credentials(
            make_request(headers),
            config=config,
        )


# ============================================================
# HTTP AUTHENTICATION GUARDS
# ============================================================


def test_authenticated_identity(security_app):

    response = security_app["client"].get(
        "/protected",
        headers=security_app["headers"],
    )

    assert response.status_code == 200
    assert response.json()["username"] == "securityadmin"
    assert response.json()["role"] == "ADMIN"

    session = security_app["session"]

    assert session.session_token not in response.text
    assert session.csrf_token not in response.text


@pytest.mark.parametrize(
    "scenario",
    ["missing", "malformed", "unknown", "duplicate"],
)
def test_invalid_authentication_rejected(
    security_app,
    scenario,
):

    session = security_app["session"]

    cookie = f"soc_session={session.session_token}"

    if scenario == "missing":

        headers = {}

    elif scenario == "malformed":

        headers = {
            "Cookie": "soc_session=invalid",
        }

    elif scenario == "unknown":

        headers = {
            "Cookie": f"soc_session={generate_token()}",
        }

    else:

        headers = {
            "Cookie": f"{cookie}; {cookie}",
        }

    response = security_app["client"].get(
        "/protected",
        headers=headers,
    )

    assert response.status_code == 401
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["pragma"] == "no-cache"


def test_safe_get_without_csrf(security_app):

    response = security_app["client"].get(
        "/protected",
        headers={
            "Cookie": security_app["headers"]["Cookie"],
        },
    )

    assert response.status_code == 200


@pytest.mark.parametrize(
    "method",
    ["POST", "PUT", "PATCH", "DELETE"],
)
def test_valid_unsafe_request(
    security_app,
    method,
):

    response = security_app["client"].request(
        method,
        "/protected",
        headers=security_app["headers"],
    )

    assert response.status_code == 200

    assert security_app["app"].state.mutation_count == 1


@pytest.mark.parametrize(
    "method",
    ["POST", "PUT", "PATCH", "DELETE"],
)
@pytest.mark.parametrize(
    "scenario",
    [
        "missing_csrf",
        "wrong_csrf",
        "malformed_csrf",
        "missing_origin",
        "untrusted_origin",
        "null_origin",
    ],
)
def test_invalid_unsafe_request(
    security_app,
    method,
    scenario,
):

    headers = dict(security_app["headers"])

    if scenario == "missing_csrf":

        headers.pop("X-CSRF-Token")

    elif scenario == "wrong_csrf":

        headers["X-CSRF-Token"] = generate_token()

    elif scenario == "malformed_csrf":

        headers["X-CSRF-Token"] = "invalid"

    elif scenario == "missing_origin":

        headers.pop("Origin")

    elif scenario == "untrusted_origin":

        headers["Origin"] = "https://untrusted.example"

    else:

        headers["Origin"] = "null"

    response = security_app["client"].request(
        method,
        "/protected",
        headers=headers,
    )

    assert response.status_code == 403
    assert response.headers["cache-control"] == "no-store"

    assert security_app["app"].state.mutation_count == 0


@pytest.mark.parametrize(
    "header",
    ["Origin", "X-CSRF-Token"],
)
def test_duplicate_security_headers_rejected(
    security_app,
    header,
):

    headers = list(
        security_app["headers"].items()
    )

    headers.append((
        header,
        security_app["headers"][header],
    ))

    response = security_app["client"].post(
        "/protected",
        headers=headers,
    )

    assert response.status_code == 403

    assert security_app["app"].state.mutation_count == 0


def test_invalid_csrf_does_not_refresh_session(
    security_app,
):

    database = security_app["database"]
    session = security_app["session"]

    with closing(
        sqlite3.connect(database)
    ) as connection:

        connection.execute(
            """
            UPDATE auth_sessions
            SET created_at = created_at - 60,
                last_seen_at = last_seen_at - 60
            WHERE id = ?
            """,
            (session.session_id,),
        )

        connection.commit()

    before = read_activity(
        database,
        session.session_id,
    )

    response = security_app["client"].post(
        "/protected",
        headers={
            **security_app["headers"],
            "X-CSRF-Token": generate_token(),
        },
    )

    assert response.status_code == 403

    assert read_activity(
        database,
        session.session_id,
    ) == before

    response = security_app["client"].get(
        "/protected",
        headers=security_app["headers"],
    )

    assert response.status_code == 200

    assert read_activity(
        database,
        session.session_id,
    ) > before


@pytest.mark.parametrize(
    "origin,status",
    [
        (TRUSTED_ORIGIN, 200),
        (None, 403),
        ("null", 403),
        ("https://untrusted.example", 403),
    ],
)
def test_login_origin_policy(
    security_app,
    origin,
    status,
):

    headers = (
        {}
        if origin is None
        else {"Origin": origin}
    )

    response = security_app["client"].post(
        "/login-origin",
        headers=headers,
    )

    assert response.status_code == status


def test_revoked_session_rejected(security_app):

    assert logout(
        security_app["session"].session_token,
        db_path=security_app["database"],
    )

    response = security_app["client"].get(
        "/protected",
        headers=security_app["headers"],
    )

    assert response.status_code == 401


def test_disabled_user_rejected(security_app):

    assert set_user_active(
        security_app["user"]["id"],
        False,
        db_path=security_app["database"],
    )

    response = security_app["client"].get(
        "/protected",
        headers=security_app["headers"],
    )

    assert response.status_code == 401


def test_missing_startup_state_fails_closed(
    security_app,
):

    del security_app["app"].state.startup_state

    response = security_app["client"].get(
        "/protected",
        headers=security_app["headers"],
    )

    assert response.status_code == 503
    assert response.headers["cache-control"] == "no-store"


def test_database_error_returns_safe_response(
    security_app,
    monkeypatch,
):

    sensitive_message = "Synthetic internal database detail"

    def fail(*args, **kwargs):

        raise sqlite3.OperationalError(
            sensitive_message
        )

    monkeypatch.setattr(
        http_dependencies,
        "authenticate",
        fail,
    )

    response = security_app["client"].get(
        "/protected",
        headers=security_app["headers"],
    )

    assert response.status_code == 503
    assert sensitive_message not in response.text

    assert response.headers["cache-control"] == "no-store"


def test_session_revoked_between_authentication_stages(
    security_app,
    monkeypatch,
):

    original = http_dependencies.authenticate

    calls = []

    def authenticate_then_revoke(
        token,
        *,
        db_path,
        touch,
    ):

        calls.append(touch)

        if touch:

            logout(token, db_path=db_path)

        return original(
            token,
            db_path=db_path,
            touch=touch,
        )

    monkeypatch.setattr(
        http_dependencies,
        "authenticate",
        authenticate_then_revoke,
    )

    response = security_app["client"].post(
        "/protected",
        headers=security_app["headers"],
    )

    assert response.status_code == 401

    assert calls == [False, True]

    assert security_app["app"].state.mutation_count == 0
