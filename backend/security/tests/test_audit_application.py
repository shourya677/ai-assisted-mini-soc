
import secrets

import pytest
from fastapi.testclient import TestClient

from backend.database import connection
from backend.auth.admin_provisioning import provision_initial_admin

from backend.security.audit_service import (
    AuditEvent,
    list_audit_events,
)

from backend.security.audit_middleware import (
    SOC_MUTATION_EVENTS,
)


ORIGIN = {"Origin": "http://testserver"}


@pytest.fixture
def application(tmp_path, monkeypatch):

    database = tmp_path / "audit-application.db"

    monkeypatch.setattr(connection, "DB_PATH", database)
    monkeypatch.setenv("SOC_ENVIRONMENT", "testing")
    monkeypatch.setenv(
        "SOC_TRUSTED_ORIGINS", "http://testserver"
    )
    monkeypatch.setenv("ML_ALERT_DB_PATH", str(database))

    from backend import api

    monkeypatch.setattr(api, "ML_ALERT_DB_PATH", str(database))

    password = secrets.token_urlsafe(32)

    with TestClient(api.app) as client:

        user = provision_initial_admin(
            "audit_test_admin",
            password,
            db_path=database,
        )

        yield client, database, user, password


def login(client, password):
    return client.post(
        "/auth/login",
        headers=ORIGIN,
        json={
            "username": "audit_test_admin",
            "password": password,
        },
    )


def event_rows(database, event):
    return list_audit_events(
        db_path=database,
        event=event,
    )


def test_anonymous_audit_access_denied(application):

    client, database, _, _ = application

    response = client.get("/audit/events")

    assert response.status_code == 401

    assert event_rows(
        database,
        AuditEvent.AUTHENTICATION_DENIED,
    )


def test_failed_login_persisted(application):

    client, database, _, _ = application

    response = login(client, "incorrect-synthetic-password")

    assert response.status_code == 401

    rows = event_rows(database, AuditEvent.LOGIN_FAILURE)

    assert len(rows) == 1
    assert rows[0]["actor_user_id"] is None
    assert rows[0]["http_status"] == 401


def test_successful_login_actor_persisted(application):

    client, database, user, password = application

    response = login(client, password)

    assert response.status_code == 200

    rows = event_rows(database, AuditEvent.LOGIN_SUCCESS)

    assert len(rows) == 1
    assert rows[0]["actor_user_id"] == user["id"]
    assert rows[0]["http_status"] == 200


def test_administrator_audit_access(application):

    client, _, _, password = application

    assert login(client, password).status_code == 200

    response = client.get("/audit/events")

    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"

    data = response.json()

    assert data["count"] >= 1

    assert any(
        row["event_type"] == "LOGIN_SUCCESS"
        for row in data["events"]
    )


def test_audit_filter_and_limit(application):

    client, _, _, password = application

    assert login(client, "wrong-password").status_code == 401
    assert login(client, password).status_code == 200

    response = client.get(
        "/audit/events",
        params={
            "event": "LOGIN_FAILURE",
            "limit": 1,
            "offset": 0,
        },
    )

    assert response.status_code == 200
    assert response.json()["count"] == 1

    assert (
        response.json()["events"][0]["event_type"]
        == "LOGIN_FAILURE"
    )


@pytest.mark.parametrize(
    "params",
    [
        {"limit": 0},
        {"limit": 501},
        {"offset": -1},
        {"offset": 100001},
        {"event": "INVALID_EVENT"},
    ],
)
def test_invalid_audit_queries(application, params):

    client, _, _, password = application

    assert login(client, password).status_code == 200

    assert client.get(
        "/audit/events",
        params=params,
    ).status_code == 422


def test_csrf_rejection_persisted(application):

    client, database, _, password = application

    assert login(client, password).status_code == 200

    response = client.post(
        "/auth/logout",
        headers=ORIGIN,
    )

    assert response.status_code == 403

    assert event_rows(
        database,
        AuditEvent.CSRF_REJECTED,
    )

    assert client.get("/auth/me").status_code == 200


def test_logout_persisted(application):

    client, database, user, password = application

    assert login(client, password).status_code == 200

    csrf = client.cookies.get("soc_csrf")

    assert csrf

    response = client.post(
        "/auth/logout",
        headers={
            **ORIGIN,
            "X-CSRF-Token": csrf,
        },
    )

    assert response.status_code == 200

    rows = event_rows(database, AuditEvent.LOGOUT_SUCCESS)

    assert len(rows) == 1
    assert rows[0]["actor_user_id"] == user["id"]

    assert client.get("/audit/events").status_code == 401


def test_rate_limit_persisted(application):

    client, database, _, _ = application

    statuses = []

    for _ in range(11):
        response = login(client, "wrong-password")
        statuses.append(response.status_code)

        if response.status_code == 429:
            break

    assert 429 in statuses

    assert event_rows(
        database,
        AuditEvent.RATE_LIMIT_EXCEEDED,
    )


def test_alert_acknowledgement_persisted(application):

    client, database, user, password = application

    assert login(client, password).status_code == 200

    response = client.get(
        "/alerts",
        params={"status": "OPEN", "limit": 1},
    )

    assert response.status_code == 200

    alerts = response.json()["alerts"]

    assert alerts, "Synthetic open alert required."

    alert_id = alerts[0]["id"]

    response = client.post(
        f"/alerts/{alert_id}/acknowledge",
        headers={
            **ORIGIN,
            "X-CSRF-Token": client.cookies.get("soc_csrf"),
        },
    )

    assert response.status_code == 200

    rows = event_rows(
        database,
        AuditEvent.ALERT_ACKNOWLEDGED,
    )

    assert len(rows) == 1
    assert rows[0]["actor_user_id"] == user["id"]


def test_audit_response_contains_only_allowed_fields(application):

    client, _, _, password = application

    assert login(client, password).status_code == 200

    response = client.get("/audit/events")

    assert response.status_code == 200
    assert password not in response.text

    expected = {
        "id",
        "occurred_at",
        "event_type",
        "severity",
        "actor_user_id",
        "http_status",
    }

    for row in response.json()["events"]:
        assert set(row) == expected


def test_non_admin_audit_access_denied(application):

    from backend.auth.permissions import Permission
    from backend.auth.rbac_dependencies import require_permission
    from backend.auth.http_dependencies import (
        require_authenticated_session,
    )
    from backend.auth.session_service import SessionIdentity
    from backend import api
    from dataclasses import replace

    client, database, _, password = application

    assert login(client, password).status_code == 200

    def restricted_identity():
        from backend.auth.authentication_service import authenticate

        identity = authenticate(
            client.cookies.get("soc_session"),
            db_path=database,
            touch=False,
        )

        assert isinstance(identity, SessionIdentity)

        return replace(identity, role="VIEWER")

    api.app.dependency_overrides[
        require_authenticated_session
    ] = restricted_identity

    try:
        response = client.get("/audit/events")
        assert response.status_code == 403

        assert event_rows(
            database,
            AuditEvent.PERMISSION_DENIED,
        )

    finally:
        api.app.dependency_overrides.pop(
            require_authenticated_session,
            None,
        )


def test_remaining_route_mappings():

    assert SOC_MUTATION_EVENTS[
        ("POST", "/logs/analyze")
    ] == AuditEvent.LOG_ANALYSIS_COMPLETED

    assert SOC_MUTATION_EVENTS[
        ("POST", "/ml-detection/analyze")
    ] == AuditEvent.ML_ANALYSIS_COMPLETED
