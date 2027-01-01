
"""Regression tests for authentication enforcement on SOC APIs."""

import hashlib
import sqlite3

from contextlib import closing

import pytest

from fastapi.testclient import TestClient

from backend.auth.admin_provisioning import (
    provision_initial_admin,
)

from backend.auth.token_service import (
    generate_token,
)


# ============================================================
# TEST CONFIGURATION
# ============================================================


USERNAME = "ProtectionAdmin"

PASSWORD = "SyntheticProtectionPassword2026!"

ORIGIN = "http://testserver"

LOGIN_BODY = {
    "username": USERNAME,
    "password": PASSWORD,
}


READ_ENDPOINTS = [
    "/audit/events",
    "/alerts",
    "/alerts/stats",
    "/alerts/1",
    "/incidents",
    "/incidents/1",
    "/ml-alerts",
    "/ml-alerts/stats",
    "/ml-alerts/1",
]


MUTATION_ENDPOINTS = [
    ("POST", "/alerts/1/acknowledge"),
    ("POST", "/alerts/1/resolve"),
    ("PATCH", "/incidents/1/status"),
    ("POST", "/logs/upload"),
    ("POST", "/logs/analyze"),
    ("POST", "/ml-detection/analyze"),
]


PROTECTED_ENDPOINTS = [
    ("GET", path)
    for path in READ_ENDPOINTS
] + MUTATION_ENDPOINTS


PUBLIC_ENDPOINTS = [
    "/",
    "/health",
]


# ============================================================
# FIXTURES
# ============================================================


@pytest.fixture
def soc_app(tmp_path, monkeypatch):

    from backend.database import connection

    database = tmp_path / "protected-soc.db"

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

    with TestClient(app) as client:

        assert (
            app.state.startup_state.database_path
            == database
        )

        user = provision_initial_admin(
            USERNAME,
            PASSWORD,
            db_path=database,
        )

        yield {
            "app": app,
            "client": client,
            "database": database,
            "user": user,
        }


@pytest.fixture
def authenticated(soc_app):

    client = soc_app["client"]

    response = client.post(
        "/auth/login",
        json=LOGIN_BODY,
        headers={"Origin": ORIGIN},
    )

    assert response.status_code == 200

    session_token = client.cookies.get(
        "soc_session"
    )

    csrf_token = client.cookies.get(
        "soc_csrf"
    )

    assert session_token

    assert csrf_token

    return {
        **soc_app,
        "session_token": session_token,
        "csrf_token": csrf_token,
        "headers": {
            "Origin": ORIGIN,
            "X-CSRF-Token": csrf_token,
        },
    }


# ============================================================
# REQUEST HELPERS
# ============================================================


def request_endpoint(
    client,
    method,
    path,
    *,
    headers=None,
):

    kwargs = {
        "headers": headers or {},
    }

    if path in {
        "/logs/upload",
        "/logs/analyze",
    }:

        kwargs["files"] = {
            "file": (
                "synthetic-security.log",
                b"LOGIN_FAILED user=admin ip=192.0.2.10\n",
                "text/plain",
            )
        }

    elif path == "/ml-detection/analyze":

        kwargs["files"] = {
            "file": (
                "synthetic-ml.csv",
                b"timestamp,user,computer\n",
                "text/csv",
            )
        }

    elif method == "PATCH":

        kwargs["json"] = {
            "status": "RESOLVED"
        }

    return client.request(
        method,
        path,
        **kwargs,
    )


def assert_security_response(
    response,
    expected_status,
):

    assert response.status_code == expected_status, (
        f"Expected {expected_status}, "
        f"received {response.status_code}"
    )

    assert (
        response.headers.get("cache-control")
        == "no-store"
    )

    assert (
        response.headers.get("pragma")
        == "no-cache"
    )


def database_snapshot(database):
    """Capture application table contents without auth state."""

    excluded = {
        "users",
        "auth_sessions",
        "sqlite_sequence",
    }

    with closing(
        sqlite3.connect(database)
    ) as connection:

        tables = connection.execute(
            """
            SELECT name
            FROM sqlite_master
            WHERE type = 'table'
            ORDER BY name
            """
        ).fetchall()

        snapshot = {}

        for (table,) in tables:

            if table in excluded:

                continue

            if table.startswith("sqlite_"):

                continue

            quoted = (
                '"'
                + table.replace('"', '""')
                + '"'
            )

            rows = connection.execute(
                f"SELECT * FROM {quoted}"
            ).fetchall()

            snapshot[table] = tuple(
                sorted(
                    repr(row)
                    for row in rows
                )
            )

        return snapshot



def audit_snapshot(database):
    """Capture complete audit rows in append order."""

    with closing(sqlite3.connect(database)) as connection:
        return tuple(connection.execute(
            """
            SELECT id, occurred_at, event_type, severity,
                   actor_user_id, http_status
            FROM security_audit_events
            ORDER BY id
            """
        ).fetchall())


def rejection_snapshot(database):
    """Capture business state and audit state independently."""

    business = database_snapshot(database)

    assert "security_audit_events" in business

    business.pop("security_audit_events")

    return business, audit_snapshot(database)


def assert_rejection_effects(database, before, event, status):
    """Rejected requests must not modify business data."""

    previous_business, previous_audit = before

    current_business, current_audit = rejection_snapshot(database)

    assert current_business == previous_business, (
        "Rejected request modified business data."
    )

    assert current_audit[:len(previous_audit)] == previous_audit, (
        "Existing audit records were modified or removed."
    )

    added = current_audit[len(previous_audit):]

    assert len(added) == 1, (
        "Rejected request must create exactly one audit record."
    )

    row = added[0]

    assert row[2] == event
    assert row[3] == "WARNING"
    assert row[5] == status
    assert isinstance(row[1], int)
    assert row[1] > 0

    if previous_audit:
        assert row[0] > previous_audit[-1][0]

    if status == 401:
        assert row[4] is None


# ============================================================
# PUBLIC ENDPOINTS
# ============================================================


@pytest.mark.parametrize(
    "path",
    PUBLIC_ENDPOINTS,
)
def test_public_endpoint_remains_accessible(
    soc_app,
    path,
):

    response = soc_app["client"].get(path)

    assert response.status_code == 200


# ============================================================
# UNAUTHENTICATED ACCESS
# ============================================================


@pytest.mark.parametrize(
    "method,path",
    PROTECTED_ENDPOINTS,
)
def test_protected_endpoint_requires_session(
    soc_app,
    method,
    path,
):

    before = rejection_snapshot(
        soc_app["database"]
    )

    response = request_endpoint(
        soc_app["client"],
        method,
        path,
    )

    assert_security_response(
        response,
        401,
    )

    assert response.json() == {
        "detail": "Authentication required."
    }

    assert_rejection_effects(
        soc_app["database"],
        before,
        "AUTHENTICATION_DENIED",
        401,
    )


# ============================================================
# INVALID SESSION ACCESS
# ============================================================


@pytest.mark.parametrize(
    "method,path",
    PROTECTED_ENDPOINTS,
)
def test_unknown_session_rejected(
    soc_app,
    method,
    path,
):

    before = rejection_snapshot(
        soc_app["database"]
    )

    response = request_endpoint(
        soc_app["client"],
        method,
        path,
        headers={
            "Cookie": (
                "soc_session="
                + generate_token()
            ),
            "Origin": ORIGIN,
            "X-CSRF-Token": generate_token(),
        },
    )

    assert_security_response(
        response,
        401,
    )

    assert_rejection_effects(
        soc_app["database"],
        before,
        "AUTHENTICATION_DENIED",
        401,
    )


@pytest.mark.parametrize(
    "method,path",
    PROTECTED_ENDPOINTS,
)
def test_malformed_session_rejected(
    soc_app,
    method,
    path,
):

    response = request_endpoint(
        soc_app["client"],
        method,
        path,
        headers={
            "Cookie": "soc_session=invalid-token",
        },
    )

    assert_security_response(
        response,
        401,
    )


# ============================================================
# AUTHENTICATED READ ACCESS
# ============================================================


@pytest.mark.parametrize(
    "path",
    READ_ENDPOINTS,
)
def test_authenticated_read_access(
    authenticated,
    path,
):

    response = authenticated["client"].get(path)

    # Collection endpoints must succeed.
    # Individual records may legitimately be absent.

    if path in {
        "/alerts/1",
        "/incidents/1",
        "/ml-alerts/1",
    }:

        assert response.status_code in {
            200,
            404,
        }

    else:

        assert response.status_code == 200


@pytest.mark.parametrize(
    "path",
    READ_ENDPOINTS,
)
def test_safe_reads_do_not_require_csrf(
    authenticated,
    path,
):

    response = authenticated["client"].get(
        path,
        headers={
            "Origin": ORIGIN,
        },
    )

    assert response.status_code in {
        200,
        404,
    }


# ============================================================
# MUTATION CSRF ENFORCEMENT
# ============================================================


@pytest.mark.parametrize(
    "method,path",
    MUTATION_ENDPOINTS,
)
@pytest.mark.parametrize(
    "scenario",
    [
        "missing_csrf",
        "incorrect_csrf",
        "malformed_csrf",
        "missing_origin",
        "untrusted_origin",
        "null_origin",
    ],
)
def test_mutation_security_rejection(
    authenticated,
    method,
    path,
    scenario,
):

    headers = dict(
        authenticated["headers"]
    )

    if scenario == "missing_csrf":

        headers.pop("X-CSRF-Token")

    elif scenario == "incorrect_csrf":

        headers["X-CSRF-Token"] = generate_token()

    elif scenario == "malformed_csrf":

        headers["X-CSRF-Token"] = "invalid"

    elif scenario == "missing_origin":

        headers.pop("Origin")

    elif scenario == "untrusted_origin":

        headers["Origin"] = (
            "https://untrusted.example"
        )

    elif scenario == "null_origin":

        headers["Origin"] = "null"

    before = rejection_snapshot(
        authenticated["database"]
    )

    response = request_endpoint(
        authenticated["client"],
        method,
        path,
        headers=headers,
    )

    assert_security_response(
        response,
        403,
    )

    assert response.json() == {
        "detail": "Request security validation failed."
    }

    assert_rejection_effects(
        authenticated["database"],
        before,
        "CSRF_REJECTED",
        403,
    )

    assert (
        authenticated["client"]
        .get("/auth/me")
        .status_code == 200
    )


# ============================================================
# AUTHORIZED MUTATION ACCESS
# ============================================================


@pytest.mark.parametrize(
    "method,path",
    [
        ("POST", "/alerts/1/acknowledge"),
        ("POST", "/alerts/1/resolve"),
        ("PATCH", "/incidents/1/status"),
    ],
)
def test_valid_csrf_allows_endpoint_execution(
    authenticated,
    method,
    path,
):

    response = request_endpoint(
        authenticated["client"],
        method,
        path,
        headers=authenticated["headers"],
    )

    # Business-level validation can reject the operation.
    # Authentication and CSRF must not reject it.

    assert response.status_code in {
        200,
        400,
        404,
        409,
        422,
    }

    assert response.status_code not in {
        401,
        403,
    }


# ============================================================
# REVOKED SESSION ACCESS
# ============================================================


@pytest.mark.parametrize(
    "method,path",
    PROTECTED_ENDPOINTS,
)
def test_revoked_session_rejected(
    authenticated,
    method,
    path,
):

    client = authenticated["client"]

    response = client.post(
        "/auth/logout",
        headers=authenticated["headers"],
    )

    assert response.status_code == 200

    before = rejection_snapshot(
        authenticated["database"]
    )

    response = request_endpoint(
        client,
        method,
        path,
        headers={
            **authenticated["headers"],
            "Cookie": (
                "soc_session="
                + authenticated["session_token"]
            ),
        },
    )

    assert_security_response(
        response,
        401,
    )

    assert_rejection_effects(
        authenticated["database"],
        before,
        "AUTHENTICATION_DENIED",
        401,
    )


# ============================================================
# AUTHENTICATION FALLBACK PROTECTION
# ============================================================



@pytest.mark.parametrize(
    "path",
    READ_ENDPOINTS,
)
def test_bearer_token_does_not_replace_cookie(
    authenticated,
    path,
):

    client = authenticated["client"]

    startup_state = (
        authenticated["app"].state.startup_state
    )

    # Confirm that the original session is valid.
    assert client.get("/auth/me").status_code == 200

    # Remove browser cookies without revoking
    # the server-side session.
    client.cookies.clear()

    assert not client.cookies.get("soc_session")

    # A valid session token supplied through the
    # Authorization header must not authenticate.
    response = client.get(
        path,
        headers={
            "Authorization": (
                "Bearer "
                + authenticated["session_token"]
            ),
        },
    )

    assert_security_response(
        response,
        401,
    )

    assert response.json() == {
        "detail": "Authentication required."
    }

    # Confirm the original application lifespan
    # remains active and unchanged.
    assert (
        authenticated["app"].state.startup_state
        is startup_state
    )

    # Confirm the session itself remains valid
    # when supplied through the correct cookie.
    response = client.get(
        "/auth/me",
        headers={
            "Cookie": (
                "soc_session="
                + authenticated["session_token"]
            ),
        },
    )

    assert response.status_code == 200


# ============================================================
# OPENAPI INVENTORY
# ============================================================


def test_exact_application_endpoint_inventory(
    soc_app,
):

    schema = soc_app["app"].openapi()

    methods = {
        "get",
        "post",
        "put",
        "patch",
        "delete",
        "options",
        "head",
        "trace",
    }

    actual = {
        (method.upper(), path)
        for path, operations
        in schema["paths"].items()
        for method in operations
        if method.lower() in methods
    }

    expected = {
        ("GET", "/"),
        ("GET", "/health"),
        ("GET", "/audit/events"),
        ("POST", "/auth/login"),
        ("GET", "/auth/me"),
        ("POST", "/auth/logout"),
        ("GET", "/alerts"),
        ("GET", "/alerts/stats"),
        ("GET", "/alerts/{alert_id}"),
        ("POST", "/alerts/{alert_id}/acknowledge"),
        ("POST", "/alerts/{alert_id}/resolve"),
        ("GET", "/incidents"),
        ("GET", "/incidents/{incident_id}"),
        ("PATCH", "/incidents/{incident_id}/status"),
        ("GET", "/ml-alerts"),
        ("GET", "/ml-alerts/stats"),
        ("GET", "/ml-alerts/{alert_id}"),
        ("POST", "/logs/upload"),
        ("POST", "/logs/analyze"),
        ("POST", "/ml-detection/analyze"),
    }

    assert len(actual) == 20

    assert actual == expected
