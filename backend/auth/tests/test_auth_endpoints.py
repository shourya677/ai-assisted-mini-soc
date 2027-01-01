
"""Permanent authentication API endpoint regression tests."""

import sqlite3

from contextlib import closing
from http.cookies import SimpleCookie

import pytest

from fastapi import FastAPI
from fastapi.testclient import TestClient

from backend.auth import http_router

from backend.auth.http_router import router

from backend.auth.startup_service import (
    initialize_application,
)

from backend.auth.admin_provisioning import (
    provision_initial_admin,
)

from backend.auth.authentication_service import (
    authenticate,
)

from backend.auth.crypto_guard import (
    CryptoCapacityError,
)

from backend.auth.user_repository import (
    set_user_active,
    update_user_role,
)

from backend.auth.token_service import (
    generate_token,
    hash_token,
)


PASSWORD = "SyntheticEndpointPassword2026!"

USERNAME = "EndpointAdmin"

ORIGIN = "http://testserver"

LOGIN_BODY = {
    "username": USERNAME,
    "password": PASSWORD,
}

TEST_ENVIRONMENT = {
    "SOC_ENVIRONMENT": "testing",
    "SOC_TRUSTED_ORIGINS": ORIGIN,
}


# ============================================================
# FIXTURES
# ============================================================


@pytest.fixture
def auth_app(tmp_path):

    database = tmp_path / "auth-endpoints.db"

    state = initialize_application(
        db_path=database,
        environ=TEST_ENVIRONMENT,
    )

    user = provision_initial_admin(
        USERNAME,
        PASSWORD,
        db_path=database,
    )

    app = FastAPI()

    app.state.startup_state = state

    app.include_router(router)

    with TestClient(app) as client:

        yield {
            "app": app,
            "client": client,
            "database": database,
            "user": user,
        }


@pytest.fixture
def authenticated(auth_app):

    client = auth_app["client"]

    response = client.post(
        "/auth/login",
        json=LOGIN_BODY,
        headers={"Origin": ORIGIN},
    )

    assert response.status_code == 200

    return {
        **auth_app,
        "login_response": response,
        "identity": response.json()["user"],
        "session_token": client.cookies.get(
            "soc_session"
        ),
        "csrf_token": client.cookies.get(
            "soc_csrf"
        ),
    }


# ============================================================
# HELPERS
# ============================================================


def assert_no_cache(response):

    assert response.headers["cache-control"] == "no-store"

    assert response.headers["pragma"] == "no-cache"


def read_cookies(response):

    cookies = SimpleCookie()

    for value in response.headers.get_list(
        "set-cookie"
    ):

        cookies.load(value)

    return cookies


def read_session(database, token):

    with closing(
        sqlite3.connect(database)
    ) as connection:

        connection.row_factory = sqlite3.Row

        row = connection.execute(
            """
            SELECT *
            FROM auth_sessions
            WHERE token_hash = ?
            """,
            (hash_token(token),),
        ).fetchone()

        return dict(row) if row else None


def session_count(database):

    with closing(
        sqlite3.connect(database)
    ) as connection:

        return connection.execute(
            "SELECT COUNT(*) FROM auth_sessions"
        ).fetchone()[0]


def logout_headers(authenticated):

    return {
        "Origin": ORIGIN,
        "X-CSRF-Token": authenticated["csrf_token"],
    }


# ============================================================
# LOGIN SUCCESS
# ============================================================


def test_successful_login(authenticated):

    response = authenticated["login_response"]

    result = response.json()

    assert result["status"] == "authenticated"

    assert result["user"]["username"] == USERNAME.lower()

    assert result["user"]["role"] == "ADMIN"

    assert (
        result["user"]["user_id"]
        == authenticated["user"]["id"]
    )

    assert_no_cache(response)


def test_login_public_response_fields(authenticated):

    result = authenticated["login_response"].json()

    assert set(result) == {"status", "user"}

    assert set(result["user"]) == {
        "user_id",
        "username",
        "role",
        "expires_at",
    }


def test_login_response_excludes_credentials(
    authenticated,
):

    response = authenticated["login_response"]

    for secret in (
        PASSWORD,
        authenticated["session_token"],
        authenticated["csrf_token"],
    ):

        assert secret not in response.text


def test_login_cookie_attributes(authenticated):

    response = authenticated["login_response"]

    cookies = read_cookies(response)

    assert set(cookies) == {
        "soc_session",
        "soc_csrf",
    }

    assert cookies["soc_session"]["httponly"]

    assert not cookies["soc_csrf"]["httponly"]

    for cookie in cookies.values():

        assert cookie["samesite"].lower() == "lax"

        assert cookie["path"] == "/"

        assert not cookie["domain"]

        assert not cookie["secure"]

        assert 0 < int(cookie["max-age"]) <= 28800


def test_independent_authentication_tokens(
    authenticated,
):

    assert authenticated["session_token"]

    assert authenticated["csrf_token"]

    assert (
        authenticated["session_token"]
        != authenticated["csrf_token"]
    )


def test_session_credentials_stored_as_hashes(
    authenticated,
):

    stored = read_session(
        authenticated["database"],
        authenticated["session_token"],
    )

    assert stored is not None

    assert stored["token_hash"] == hash_token(
        authenticated["session_token"]
    )

    assert stored["csrf_token_hash"] == hash_token(
        authenticated["csrf_token"]
    )

    assert (
        authenticated["session_token"]
        not in stored.values()
    )

    assert (
        authenticated["csrf_token"]
        not in stored.values()
    )


def test_login_username_case_normalization(auth_app):

    response = auth_app["client"].post(
        "/auth/login",
        json={
            "username": USERNAME.upper(),
            "password": PASSWORD,
        },
        headers={"Origin": ORIGIN},
    )

    assert response.status_code == 200

    assert (
        response.json()["user"]["username"]
        == USERNAME.lower()
    )


# ============================================================
# LOGIN AUTHENTICATION FAILURES
# ============================================================


@pytest.mark.parametrize(
    "username,password",
    [
        (USERNAME, "IncorrectPassword2026!"),
        ("UnknownAccount", PASSWORD),
        ("UnknownAccount", "IncorrectPassword2026!"),
        (USERNAME, " "),
        (USERNAME, "a"),
    ],
)
def test_invalid_credentials(
    auth_app,
    username,
    password,
):

    response = auth_app["client"].post(
        "/auth/login",
        json={
            "username": username,
            "password": password,
        },
        headers={"Origin": ORIGIN},
    )

    assert response.status_code == 401

    assert response.json() == {
        "detail": "Invalid username or password."
    }

    assert not response.headers.get_list("set-cookie")

    assert session_count(auth_app["database"]) == 0

    assert_no_cache(response)


def test_disabled_account_cannot_login(auth_app):

    assert set_user_active(
        auth_app["user"]["id"],
        False,
        db_path=auth_app["database"],
    )

    response = auth_app["client"].post(
        "/auth/login",
        json=LOGIN_BODY,
        headers={"Origin": ORIGIN},
    )

    assert response.status_code == 401

    assert response.json() == {
        "detail": "Invalid username or password."
    }

    assert session_count(auth_app["database"]) == 0


# ============================================================
# REQUEST VALIDATION
# ============================================================


@pytest.mark.parametrize(
    "body",
    [
        {},
        {"username": USERNAME},
        {"password": PASSWORD},
        {"username": "", "password": PASSWORD},
        {"username": "ab", "password": PASSWORD},
        {"username": "a" * 65, "password": PASSWORD},
        {"username": "invalid user", "password": PASSWORD},
        {"username": 123, "password": PASSWORD},
        {"username": None, "password": PASSWORD},
        {"username": USERNAME, "password": ""},
        {"username": USERNAME, "password": None},
        {"username": USERNAME, "password": 123},
        {"username": USERNAME, "password": "a" * 129},
        {"username": USERNAME, "password": "abc\x00def"},
        {**LOGIN_BODY, "role": "ADMIN"},
        {**LOGIN_BODY, "user_id": 1},
        {**LOGIN_BODY, "is_active": True},
        [],
        "invalid-body",
        123,
        None,
    ],
)
def test_invalid_login_request(auth_app, body):

    response = auth_app["client"].post(
        "/auth/login",
        json=body,
        headers={"Origin": ORIGIN},
    )

    assert response.status_code == 422

    assert response.json() == {
        "detail": "Invalid authentication request."
    }

    assert not response.headers.get_list("set-cookie")

    assert session_count(auth_app["database"]) == 0

    assert_no_cache(response)


@pytest.mark.parametrize(
    "body",
    [
        b"{",
        b'{"username":',
        b'{"username":"admin",}',
        b'{"password":"SyntheticSensitiveValue",',
    ],
)
def test_malformed_json_sanitized(auth_app, body):

    response = auth_app["client"].post(
        "/auth/login",
        content=body,
        headers={
            "Origin": ORIGIN,
            "Content-Type": "application/json",
        },
    )

    assert response.status_code == 422

    assert response.json() == {
        "detail": "Invalid authentication request."
    }

    assert "SyntheticSensitiveValue" not in response.text

    assert_no_cache(response)


def test_sensitive_validation_input_not_disclosed(
    auth_app,
):

    secret = "SyntheticSensitivePassword" * 20

    response = auth_app["client"].post(
        "/auth/login",
        json={
            "username": USERNAME,
            "password": secret,
        },
        headers={"Origin": ORIGIN},
    )

    assert response.status_code == 422

    assert secret not in response.text

    assert "input" not in response.json()

    assert_no_cache(response)


# ============================================================
# ORIGIN SECURITY
# ============================================================


@pytest.mark.parametrize(
    "origin",
    [
        None,
        "",
        "null",
        "https://untrusted.example",
        "http://testserver.example",
        "https://testserver",
        "http://testserver:8080",
        "http://testserver/path",
        "http://testserver/",
        "http://testserver,http://evil.example",
    ],
)
def test_untrusted_login_origin(auth_app, origin):

    headers = (
        {}
        if origin is None
        else {"Origin": origin}
    )

    response = auth_app["client"].post(
        "/auth/login",
        json=LOGIN_BODY,
        headers=headers,
    )

    assert response.status_code == 403

    assert not response.headers.get_list("set-cookie")

    assert session_count(auth_app["database"]) == 0

    assert_no_cache(response)


def test_duplicate_login_origin_rejected(auth_app):

    response = auth_app["client"].post(
        "/auth/login",
        json=LOGIN_BODY,
        headers=[
            ("Origin", ORIGIN),
            ("Origin", ORIGIN),
        ],
    )

    assert response.status_code == 403

    assert session_count(auth_app["database"]) == 0


# ============================================================
# CURRENT USER ENDPOINT
# ============================================================


def test_current_user_requires_authentication(auth_app):

    response = auth_app["client"].get("/auth/me")

    assert response.status_code == 401

    assert_no_cache(response)


def test_current_user_matches_login(authenticated):

    response = authenticated["client"].get(
        "/auth/me"
    )

    assert response.status_code == 200

    assert response.json() == authenticated["identity"]

    assert_no_cache(response)


@pytest.mark.parametrize(
    "cookie",
    [
        "",
        "soc_session=",
        "soc_session=invalid",
        "soc_session=abc",
        "soc_session=invalid; soc_session=invalid",
    ],
)
def test_invalid_session_cookie(auth_app, cookie):

    response = auth_app["client"].get(
        "/auth/me",
        headers={"Cookie": cookie},
    )

    assert response.status_code == 401

    assert_no_cache(response)


def test_unknown_session_rejected(auth_app):

    response = auth_app["client"].get(
        "/auth/me",
        headers={
            "Cookie": f"soc_session={generate_token()}"
        },
    )

    assert response.status_code == 401


def test_bearer_token_fallback_disabled(authenticated):

    with TestClient(authenticated["app"]) as client:

        response = client.get(
            "/auth/me",
            headers={
                "Authorization": (
                    "Bearer "
                    + authenticated["session_token"]
                )
            },
        )

    assert response.status_code == 401


def test_query_token_fallback_disabled(authenticated):

    with TestClient(authenticated["app"]) as client:

        response = client.get(
            "/auth/me",
            params={
                "session_token":
                    authenticated["session_token"]
            },
        )

    assert response.status_code == 401


# ============================================================
# SESSION EXPIRATION AND ACCOUNT CHANGES
# ============================================================


@pytest.mark.parametrize(
    "scenario",
    ["idle", "absolute"],
)
def test_expired_session_rejected(
    authenticated,
    scenario,
):

    database = authenticated["database"]

    token = authenticated["session_token"]

    with closing(
        sqlite3.connect(database)
    ) as connection:

        if scenario == "idle":

            connection.execute(
                """
                UPDATE auth_sessions
                SET created_at = created_at - 1801,
                    last_seen_at = last_seen_at - 1801
                WHERE token_hash = ?
                """,
                (hash_token(token),),
            )

        else:

            connection.execute(
                """
                UPDATE auth_sessions
                SET created_at = created_at - 28801,
                    last_seen_at = last_seen_at - 28801,
                    expires_at = expires_at - 28801
                WHERE token_hash = ?
                """,
                (hash_token(token),),
            )

        connection.commit()

    response = authenticated["client"].get(
        "/auth/me"
    )

    assert response.status_code == 401


def test_disabled_account_revokes_session(authenticated):

    assert set_user_active(
        authenticated["user"]["id"],
        False,
        db_path=authenticated["database"],
    )

    response = authenticated["client"].get(
        "/auth/me"
    )

    assert response.status_code == 401


@pytest.mark.parametrize(
    "role",
    ["ANALYST", "VIEWER"],
)
def test_role_change_revokes_session(
    authenticated,
    role,
):

    assert update_user_role(
        authenticated["user"]["id"],
        role,
        db_path=authenticated["database"],
    )

    response = authenticated["client"].get(
        "/auth/me"
    )

    assert response.status_code == 401


def test_relogin_returns_updated_role(authenticated):

    assert update_user_role(
        authenticated["user"]["id"],
        "ANALYST",
        db_path=authenticated["database"],
    )

    response = authenticated["client"].post(
        "/auth/login",
        json=LOGIN_BODY,
        headers={"Origin": ORIGIN},
    )

    assert response.status_code == 200

    assert response.json()["user"]["role"] == "ANALYST"


# ============================================================
# LOGOUT SECURITY
# ============================================================


def test_logout_requires_authentication(auth_app):

    response = auth_app["client"].post(
        "/auth/logout",
        headers={"Origin": ORIGIN},
    )

    assert response.status_code == 401

    assert_no_cache(response)


@pytest.mark.parametrize(
    "scenario",
    [
        "missing_csrf",
        "incorrect_csrf",
        "malformed_csrf",
        "missing_origin",
        "untrusted_origin",
        "null_origin",
        "csrf_cookie_only",
    ],
)
def test_invalid_logout_preserves_session(
    authenticated,
    scenario,
):

    headers = logout_headers(authenticated)

    if scenario == "missing_csrf":

        headers.pop("X-CSRF-Token")

    elif scenario == "incorrect_csrf":

        headers["X-CSRF-Token"] = generate_token()

    elif scenario == "malformed_csrf":

        headers["X-CSRF-Token"] = "invalid"

    elif scenario == "missing_origin":

        headers.pop("Origin")

    elif scenario == "untrusted_origin":

        headers["Origin"] = "https://untrusted.example"

    elif scenario == "null_origin":

        headers["Origin"] = "null"

    else:

        headers.pop("X-CSRF-Token")

    response = authenticated["client"].post(
        "/auth/logout",
        headers=headers,
    )

    assert response.status_code == 403

    assert_no_cache(response)

    assert not response.headers.get_list("set-cookie")

    stored = read_session(
        authenticated["database"],
        authenticated["session_token"],
    )

    assert stored["revoked_at"] is None

    assert (
        authenticated["client"]
        .get("/auth/me")
        .status_code == 200
    )


def test_successful_logout(authenticated):

    response = authenticated["client"].post(
        "/auth/logout",
        headers=logout_headers(authenticated),
    )

    assert response.status_code == 200

    assert response.json() == {
        "status": "logged_out"
    }

    assert_no_cache(response)


def test_logout_clears_authentication_cookies(
    authenticated,
):

    response = authenticated["client"].post(
        "/auth/logout",
        headers=logout_headers(authenticated),
    )

    assert response.status_code == 200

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

    assert cookies["soc_session"]["httponly"]

    assert not cookies["soc_csrf"]["httponly"]

    assert (
        authenticated["client"].cookies.get(
            "soc_session"
        ) is None
    )

    assert (
        authenticated["client"].cookies.get(
            "soc_csrf"
        ) is None
    )


def test_logout_persists_session_revocation(
    authenticated,
):

    response = authenticated["client"].post(
        "/auth/logout",
        headers=logout_headers(authenticated),
    )

    assert response.status_code == 200

    stored = read_session(
        authenticated["database"],
        authenticated["session_token"],
    )

    assert stored["revoked_at"] is not None


def test_revoked_session_cannot_be_replayed(
    authenticated,
):

    client = authenticated["client"]

    response = client.post(
        "/auth/logout",
        headers=logout_headers(authenticated),
    )

    assert response.status_code == 200

    response = client.get(
        "/auth/me",
        headers={
            "Cookie": (
                "soc_session="
                + authenticated["session_token"]
            )
        },
    )

    assert response.status_code == 401


def test_repeated_logout_rejected(authenticated):

    client = authenticated["client"]

    response = client.post(
        "/auth/logout",
        headers=logout_headers(authenticated),
    )

    assert response.status_code == 200

    response = client.post(
        "/auth/logout",
        headers=logout_headers(authenticated),
    )

    assert response.status_code == 401


def test_logout_does_not_revoke_independent_session(
    authenticated,
):

    with TestClient(authenticated["app"]) as second:

        response = second.post(
            "/auth/login",
            json=LOGIN_BODY,
            headers={"Origin": ORIGIN},
        )

        assert response.status_code == 200

        second_token = second.cookies.get(
            "soc_session"
        )

        assert (
            second_token
            != authenticated["session_token"]
        )

        response = authenticated["client"].post(
            "/auth/logout",
            headers=logout_headers(authenticated),
        )

        assert response.status_code == 200

        assert second.get("/auth/me").status_code == 200


# ============================================================
# SERVICE FAILURE HANDLING
# ============================================================


def test_login_database_failure_sanitized(
    auth_app,
    monkeypatch,
):

    def fail(*args, **kwargs):

        raise sqlite3.OperationalError(
            "Synthetic internal database details"
        )

    monkeypatch.setattr(
        http_router,
        "login",
        fail,
    )

    response = auth_app["client"].post(
        "/auth/login",
        json=LOGIN_BODY,
        headers={"Origin": ORIGIN},
    )

    assert response.status_code == 503

    assert "Synthetic internal" not in response.text

    assert not response.headers.get_list("set-cookie")

    assert_no_cache(response)


def test_crypto_capacity_failure(
    auth_app,
    monkeypatch,
):

    def fail(*args, **kwargs):

        raise CryptoCapacityError(
            "Synthetic capacity failure"
        )

    monkeypatch.setattr(
        http_router,
        "login",
        fail,
    )

    response = auth_app["client"].post(
        "/auth/login",
        json=LOGIN_BODY,
        headers={"Origin": ORIGIN},
    )

    assert response.status_code == 503

    assert response.headers["retry-after"] == "1"

    assert "Synthetic capacity" not in response.text

    assert_no_cache(response)


def test_cookie_failure_revokes_new_session(
    auth_app,
    monkeypatch,
):

    original_login = http_router.login

    issued = []

    def capture_login(*args, **kwargs):

        result = original_login(*args, **kwargs)

        issued.append(result)

        return result

    def fail(*args, **kwargs):

        raise http_router.CookieSecurityError(
            "Synthetic cookie issuance failure"
        )

    monkeypatch.setattr(
        http_router,
        "login",
        capture_login,
    )

    monkeypatch.setattr(
        http_router,
        "set_authentication_cookies",
        fail,
    )

    response = auth_app["client"].post(
        "/auth/login",
        json=LOGIN_BODY,
        headers={"Origin": ORIGIN},
    )

    assert response.status_code == 503

    assert len(issued) == 1

    assert not response.headers.get_list("set-cookie")

    stored = read_session(
        auth_app["database"],
        issued[0].session_token,
    )

    assert stored["revoked_at"] is not None

    assert authenticate(
        issued[0].session_token,
        db_path=auth_app["database"],
        touch=False,
    ) is None

    assert_no_cache(response)


def test_logout_database_failure_preserves_session(
    authenticated,
    monkeypatch,
):

    def fail(*args, **kwargs):

        raise sqlite3.OperationalError(
            "Synthetic logout database failure"
        )

    monkeypatch.setattr(
        http_router,
        "logout",
        fail,
    )

    response = authenticated["client"].post(
        "/auth/logout",
        headers=logout_headers(authenticated),
    )

    assert response.status_code == 503

    assert "Synthetic logout" not in response.text

    assert not response.headers.get_list("set-cookie")

    stored = read_session(
        authenticated["database"],
        authenticated["session_token"],
    )

    assert stored["revoked_at"] is None

    assert_no_cache(response)


def test_missing_startup_state_rejected(auth_app):

    del auth_app["app"].state.startup_state

    response = auth_app["client"].post(
        "/auth/login",
        json=LOGIN_BODY,
        headers={"Origin": ORIGIN},
    )

    assert response.status_code == 503

    assert_no_cache(response)


# ============================================================
# PRODUCTION COOKIE SECURITY
# ============================================================


def test_production_cookie_security(tmp_path):

    database = tmp_path / "production-auth.db"

    origin = "https://soc.example.com"

    state = initialize_application(
        db_path=database,
        environ={
            "SOC_ENVIRONMENT": "production",
            "SOC_TRUSTED_ORIGINS": origin,
        },
    )

    provision_initial_admin(
        USERNAME,
        PASSWORD,
        db_path=database,
    )

    app = FastAPI()

    app.state.startup_state = state

    app.include_router(router)

    with TestClient(
        app,
        base_url=origin,
    ) as client:

        response = client.post(
            "/auth/login",
            json=LOGIN_BODY,
            headers={"Origin": origin},
        )

        assert response.status_code == 200

        cookies = read_cookies(response)

        assert cookies["soc_session"]["secure"]

        assert cookies["soc_csrf"]["secure"]

        assert cookies["soc_session"]["httponly"]

        assert not cookies["soc_csrf"]["httponly"]

        assert client.get("/auth/me").status_code == 200

        response = client.post(
            "/auth/logout",
            headers={
                "Origin": origin,
                "X-CSRF-Token": client.cookies.get(
                    "soc_csrf"
                ),
            },
        )

        assert response.status_code == 200

        cookies = read_cookies(response)

        assert cookies["soc_session"]["secure"]

        assert cookies["soc_csrf"]["secure"]

        assert cookies["soc_session"]["max-age"] == "0"

        assert cookies["soc_csrf"]["max-age"] == "0"


# ============================================================
# MAIN APPLICATION INTEGRATION
# ============================================================


def test_main_application_authentication_integration(
    tmp_path,
    monkeypatch,
):

    from backend.database import connection

    database = tmp_path / "integrated-auth.db"

    monkeypatch.setattr(
        connection,
        "DB_PATH",
        database,
    )

    monkeypatch.setenv(
        "SOC_ENVIRONMENT",
        "testing",
    )

    monkeypatch.setenv(
        "SOC_TRUSTED_ORIGINS",
        ORIGIN,
    )

    monkeypatch.setenv(
        "ML_ALERT_DB_PATH",
        str(database),
    )

    from backend import api

    from backend.app.main import app

    monkeypatch.setattr(
        api,
        "ML_ALERT_DB_PATH",
        str(database),
    )

    assert app is api.app

    schema = app.openapi()

    assert "/auth/login" in schema["paths"]

    assert "post" in schema["paths"]["/auth/login"]

    assert "get" in schema["paths"]["/auth/me"]

    assert "post" in schema["paths"]["/auth/logout"]

    with TestClient(app) as client:

        assert (
            app.state.startup_state.database_path
            == database
        )

        provision_initial_admin(
            USERNAME,
            PASSWORD,
            db_path=database,
        )

        response = client.post(
            "/auth/login",
            json=LOGIN_BODY,
            headers={"Origin": ORIGIN},
        )

        assert response.status_code == 200

        assert client.get("/auth/me").status_code == 200

        response = client.post(
            "/auth/logout",
            headers={
                "Origin": ORIGIN,
                "X-CSRF-Token": client.cookies.get(
                    "soc_csrf"
                ),
            },
        )

        assert response.status_code == 200

        assert client.get("/auth/me").status_code == 401

    assert not hasattr(app.state, "startup_state")
