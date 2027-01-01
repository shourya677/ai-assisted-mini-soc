
import pytest
import backend.api as api_module

from fastapi.testclient import TestClient
import backend.database.connection as database_connection


# ============================================================
# ISOLATED TEST ENVIRONMENT
# ============================================================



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


@pytest.fixture
def client(tmp_path, monkeypatch):
    """Isolate both application and ML databases."""

    db_path = tmp_path / "ml_detection_errors.db"

    monkeypatch.setenv("SOC_ENVIRONMENT", "testing")
    monkeypatch.setenv(
        "SOC_TRUSTED_ORIGINS",
        "http://testserver",
    )

    monkeypatch.setattr(
        database_connection,
        "DB_PATH",
        db_path,
    )

    monkeypatch.setattr(
        api_module,
        "ML_ALERT_DB_PATH",
        str(db_path),
    )

    with TestClient(api_module.app) as test_client:

        assert (
            api_module.app.state.startup_state.database_path
            == db_path.resolve()
        )

        _authenticate_functional_test_client(test_client, db_path, tmp_path)


        yield test_client


# ============================================================
# FILE VALIDATION TESTS
# ============================================================

def test_ml_upload_rejects_invalid_file_extension(client):
    response = client.post(
        "/ml-detection/analyze",
        files={
            "file": (
                "invalid_test.txt",
                b"This is not a CSV file.",
                "text/plain",
            )
        },
    )

    assert response.status_code == 400


def test_ml_upload_rejects_empty_csv(client):
    response = client.post(
        "/ml-detection/analyze",
        files={
            "file": (
                "empty.csv",
                b"",
                "text/csv",
            )
        },
    )

    assert response.status_code == 400


# ============================================================
# STREAMING RESPONSE TEST
# ============================================================

def test_ml_upload_returns_summary_without_alert_arrays(
    client,
    monkeypatch,
    tmp_path,
):
    class FakeDetector:
        feature_columns = [
            "failure_ratio",
            "failed_attempts",
            "unique_destination_computers",
            "unique_authentication_types",
        ]

    captured = {}

    def fake_streaming_pipeline(
        csv_path,
        detector,
        chunk_size,
        prediction_batch_size,
        db_path,
        processing_run_id=None,
    ):
        captured["csv_path"] = csv_path
        captured["detector"] = detector
        captured["chunk_size"] = chunk_size
        captured["prediction_batch_size"] = prediction_batch_size
        captured["db_path"] = db_path
        captured["processing_run_id"] = processing_run_id

        return {
            "records_processed": 100,
            "valid_records": 95,
            "total_windows": 12,
            "anomaly_count": 3,
            "alerts_saved": 3,
        }

    fake_detector = FakeDetector()

    monkeypatch.setattr(
        api_module,
        "get_ml_detector",
        lambda: fake_detector,
    )

    monkeypatch.setattr(
        api_module,
        "run_ml_detection_streaming",
        fake_streaming_pipeline,
    )

    response = client.post(
        "/ml-detection/analyze",
        files={
            "file": (
                "authentication.csv",
                b"time,source_user,destination_user\n100,U1,U2\n",
                "text/csv",
            )
        },
    )

    assert response.status_code == 200

    data = response.json()

    assert data["filename"] == "authentication.csv"
    assert data["status"] == "success"
    assert data["model"] == "Isolation Forest"
    assert data["features_used"] == fake_detector.feature_columns
    assert data["records_processed"] == 100
    assert data["windows_analyzed"] == 12
    assert data["anomalies_detected"] == 3
    assert data["alerts_saved"] == 3

    assert "alerts" not in data
    assert "saved_alert_ids" not in data

    assert captured["detector"] is fake_detector
    assert captured["chunk_size"] == 50_000
    assert captured["prediction_batch_size"] == 5_000

    # Verify that the API uses the isolated test database.
    assert captured["db_path"] == str(
        tmp_path / "ml_detection_errors.db"
    )

    # Verify that a processing run was created.
    assert captured["processing_run_id"] is not None
