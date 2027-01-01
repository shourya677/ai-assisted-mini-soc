
import pytest
from fastapi.testclient import TestClient

import backend.database.connection as database_connection

import backend.api as api_module
from backend.api import app


client = None




def _authenticate_functional_test_client(
    test_client,
    expected_db,
    tmp_path,
):
    """Authenticate using the isolated functional test database."""

    from backend.auth.admin_provisioning import (
        provision_initial_admin,
    )

    state = test_client.app.state.startup_state

    assert state.http_config.environment == "testing"

    database = state.database_path.resolve()

    assert database == expected_db.resolve()

    assert database.is_relative_to(
        tmp_path.resolve()
    )

    assert database.is_file()

    username = "FunctionalTestAdmin"
    password = "SyntheticFunctionalTestPassword2026!"

    user = provision_initial_admin(
        username,
        password,
        db_path=database,
    )

    response = test_client.post(
        "/auth/login",
        json={
            "username": username,
            "password": password,
        },
        headers={
            "Origin": "http://testserver",
        },
    )

    assert response.status_code == 200

    assert response.json()["user"]["user_id"] == user["id"]

    assert response.json()["user"]["role"] == "ADMIN"

    assert test_client.cookies.get("soc_session")

    csrf_token = test_client.cookies.get("soc_csrf")

    assert csrf_token

    test_client.headers.update({
        "Origin": "http://testserver",
        "X-CSRF-Token": csrf_token,
    })

    response = test_client.get("/auth/me")

    assert response.status_code == 200

    assert response.json()["user_id"] == user["id"]


@pytest.fixture(autouse=True)
def isolate_database(tmp_path, monkeypatch):
    """Run every API test inside an isolated application lifespan."""

    test_db_path = tmp_path / "test_soc.db"

    monkeypatch.setenv("SOC_ENVIRONMENT", "testing")
    monkeypatch.setenv(
        "SOC_TRUSTED_ORIGINS",
        "http://testserver",
    )

    monkeypatch.setattr(
        database_connection,
        "DB_PATH",
        test_db_path,
    )

    monkeypatch.setattr(
        api_module,
        "ML_ALERT_DB_PATH",
        str(test_db_path),
    )

    with TestClient(app) as test_client:

        assert (
            app.state.startup_state.database_path
            == test_db_path.resolve()
        )

        _authenticate_functional_test_client(test_client, test_db_path, tmp_path)


        monkeypatch.setitem(
            globals(),
            "client",
            test_client,
        )

        with database_connection.connection_scope() as connection:
            connection.execute("DELETE FROM alert_statuses")

        yield


def reset_alert_statuses():
    """Reset alert statuses directly in SQLite."""

    with database_connection.connection_scope() as connection:
        connection.execute("DELETE FROM alert_statuses")


def test_root():
    response = client.get("/")
    assert response.status_code == 200
    assert response.json()["status"] == "online"


def test_health():
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "healthy"


def test_get_alerts():
    response = client.get("/alerts")
    assert response.status_code == 200

    data = response.json()
    assert "count" in data
    assert "alerts" in data


def test_get_alert_by_id():
    reset_alert_statuses()

    response = client.get("/alerts/1")
    assert response.status_code == 200

    data = response.json()
    assert data["id"] == 1
    assert "rule" in data
    assert "source_ip" in data
    assert "severity" in data
    assert data["status"] == "OPEN"


def test_alert_not_found():
    response = client.get("/alerts/999")
    assert response.status_code == 404


def test_alert_stats():
    response = client.get("/alerts/stats")
    assert response.status_code == 200

    data = response.json()

    assert "total" in data
    assert "open" in data
    assert "acknowledged" in data
    assert "resolved" in data
    assert "high" in data
    assert "medium" in data
    assert "low" in data


def test_alert_filter_by_severity():
    response = client.get("/alerts?severity=HIGH")
    assert response.status_code == 200

    for alert in response.json()["alerts"]:
        assert alert["severity"] == "HIGH"


def test_alert_filter_by_source_ip():
    response = client.get("/alerts?source_ip=192.168.1.10")
    assert response.status_code == 200

    for alert in response.json()["alerts"]:
        assert alert["source_ip"] == "192.168.1.10"


def test_alert_filter_by_status():
    response = client.get("/alerts?status=OPEN")
    assert response.status_code == 200

    for alert in response.json()["alerts"]:
        assert alert["status"] == "OPEN"


def test_alert_pagination():
    response = client.get("/alerts?limit=1&offset=0")
    assert response.status_code == 200
    assert response.json()["count"] <= 1


def test_upload_valid_log():
    with open(
        "backend/log_ingestion/sample_security.log",
        "rb",
    ) as log_file:
        response = client.post(
            "/logs/upload",
            files={
                "file": (
                    "sample_security.log",
                    log_file,
                    "text/plain",
                )
            },
        )

    assert response.status_code == 200

    data = response.json()
    assert data["filename"] == "sample_security.log"
    assert "count" in data
    assert "alerts" in data

    if data["count"] > 0:
        alerts_response = client.get("/alerts")
        assert alerts_response.status_code == 200
        assert alerts_response.json()["count"] >= data["count"]


def test_upload_invalid_file_type():
    response = client.post(
        "/logs/upload",
        files={
            "file": (
                "test.txt",
                b"some test content",
                "text/plain",
            )
        },
    )

    assert response.status_code == 400
    assert response.json()["detail"] == "Unsupported file extension."


def test_upload_empty_log():
    response = client.post(
        "/logs/upload",
        files={
            "file": (
                "empty.log",
                b"",
                "text/plain",
            )
        },
    )

    assert response.status_code == 400
    assert response.json()["detail"] == "Uploaded file is empty."


def test_acknowledge_open_alert():
    reset_alert_statuses()

    response = client.post("/alerts/1/acknowledge")
    assert response.status_code == 200

    data = response.json()
    assert data["alert_id"] == 1
    assert data["status"] == "ACKNOWLEDGED"

    alert_response = client.get("/alerts/1")
    assert alert_response.status_code == 200
    assert alert_response.json()["status"] == "ACKNOWLEDGED"


def test_resolve_acknowledged_alert():
    reset_alert_statuses()

    acknowledge_response = client.post("/alerts/1/acknowledge")
    assert acknowledge_response.status_code == 200

    resolve_response = client.post("/alerts/1/resolve")
    assert resolve_response.status_code == 200

    data = resolve_response.json()
    assert data["alert_id"] == 1
    assert data["status"] == "RESOLVED"

    alert_response = client.get("/alerts/1")
    assert alert_response.status_code == 200
    assert alert_response.json()["status"] == "RESOLVED"


def test_resolve_open_alert():
    reset_alert_statuses()

    response = client.post("/alerts/1/resolve")
    assert response.status_code == 200

    data = response.json()
    assert data["alert_id"] == 1
    assert data["status"] == "RESOLVED"


def test_cannot_acknowledge_resolved_alert():
    reset_alert_statuses()

    resolve_response = client.post("/alerts/1/resolve")
    assert resolve_response.status_code == 200

    acknowledge_response = client.post("/alerts/1/acknowledge")
    assert acknowledge_response.status_code == 400

    data = acknowledge_response.json()
    assert "Invalid status transition" in data["detail"]


def test_alert_not_found_for_acknowledge():
    response = client.post("/alerts/999/acknowledge")
    assert response.status_code == 404


def test_alert_not_found_for_resolve():
    response = client.post("/alerts/999/resolve")
    assert response.status_code == 404
