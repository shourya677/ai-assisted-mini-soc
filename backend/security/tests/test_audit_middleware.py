
from contextlib import closing
from types import SimpleNamespace
import sqlite3

import pytest
from fastapi import FastAPI, Request
from fastapi.testclient import TestClient

from backend.security.audit_middleware import (
    SecurityAuditMiddleware,
    classify_event,
    SOC_MUTATION_EVENTS,
)

from backend.security.audit_service import (
    AuditEvent,
    initialize_audit_schema,
    list_audit_events,
)


@pytest.mark.parametrize(
    "method,path,status,csrf,expected",
    [
        ("POST", "/auth/login", 200, False, AuditEvent.LOGIN_SUCCESS),
        ("POST", "/auth/login", 401, False, AuditEvent.LOGIN_FAILURE),
        ("POST", "/auth/login", 403, True, AuditEvent.CSRF_REJECTED),
        ("POST", "/auth/login", 429, False, AuditEvent.RATE_LIMIT_EXCEEDED),
        ("POST", "/auth/login", 503, False, AuditEvent.SECURITY_FAILURE),
        ("POST", "/auth/logout", 200, False, AuditEvent.LOGOUT_SUCCESS),
        ("GET", "/alerts", 401, False, AuditEvent.AUTHENTICATION_DENIED),
        ("POST", "/alerts", 403, True, AuditEvent.CSRF_REJECTED),
        ("POST", "/alerts", 403, False, AuditEvent.PERMISSION_DENIED),
        (
            "POST", "/alerts/{alert_id}/acknowledge", 200, False,
            AuditEvent.ALERT_ACKNOWLEDGED,
        ),
        (
            "POST", "/alerts/{alert_id}/resolve", 200, False,
            AuditEvent.ALERT_RESOLVED,
        ),
        (
            "PATCH", "/incidents/{incident_id}", 200, False,
            AuditEvent.INCIDENT_MODIFIED,
        ),
        ("GET", "/health", 200, False, None),
        ("GET", "/alerts", 200, False, None),
        ("OPTIONS", "/auth/login", 403, False, None),
        ("POST", "/auth/login", 422, False, None),
        ("POST", "/alerts/{alert_id}/resolve", 404, False, None),
        ("POST", "/auth/logout", 500, False, None),
    ],
)
def test_event_classification(method, path, status, csrf, expected):
    assert classify_event(method, path, status, csrf) == expected


@pytest.fixture
def application(tmp_path):

    database = tmp_path / "middleware.db"

    with closing(sqlite3.connect(database)):
        pass

    initialize_audit_schema(database)

    app = FastAPI()
    app.state.startup_state = SimpleNamespace(
        database_path=database
    )

    app.add_middleware(SecurityAuditMiddleware)

    @app.post("/auth/login")
    def login(request: Request):
        request.state.audit_actor_user_id = 7
        return {"status": "authenticated"}

    @app.post("/alerts/{alert_id}/resolve")
    def resolve(request: Request, alert_id: int):
        request.state.audit_actor_user_id = 7
        return {"status": "resolved"}

    @app.get("/health")
    def health():
        return {"status": "ok"}

    return app, database


def test_login_persistence(application):
    app, database = application

    with TestClient(app) as client:
        response = client.post("/auth/login")

    assert response.status_code == 200

    rows = list_audit_events(db_path=database)

    assert len(rows) == 1
    assert rows[0]["event_type"] == "LOGIN_SUCCESS"
    assert rows[0]["actor_user_id"] == 7
    assert rows[0]["http_status"] == 200


def test_soc_mutation_persistence(application):
    app, database = application

    with TestClient(app) as client:
        response = client.post("/alerts/12/resolve")

    assert response.status_code == 200

    rows = list_audit_events(db_path=database)

    assert len(rows) == 1
    assert rows[0]["event_type"] == "ALERT_RESOLVED"
    assert rows[0]["actor_user_id"] == 7


def test_health_does_not_generate_audit_noise(application):
    app, database = application

    with TestClient(app) as client:
        assert client.get("/health").status_code == 200

    assert list_audit_events(db_path=database) == []


def test_request_secrets_not_persisted(application):
    app, database = application

    secret = "synthetic-confidential-value"

    with TestClient(app) as client:
        client.cookies.set("session", secret)
        response = client.post(
            "/auth/login",
            json={"password": secret},
            headers={"Authorization": secret},
        )

    assert response.status_code == 200

    assert secret not in str(
        list_audit_events(db_path=database)
    )

    assert secret.encode() not in database.read_bytes()


def test_audit_failure_preserves_response(application):
    app, database = application

    database.unlink()

    with TestClient(app) as client:
        response = client.post("/auth/login")

    assert response.status_code == 200
    assert not database.exists()


def test_route_mapping_uses_typed_events():
    for key, event in SOC_MUTATION_EVENTS.items():
        assert isinstance(event, AuditEvent)
        assert key[0] in {"POST", "PATCH", "PUT", "DELETE"}
