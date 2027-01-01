import sqlite3

import pytest
import backend.api as api_module

from fastapi.testclient import TestClient
import backend.database.connection as database_connection
from backend.ml.alert_generator import MLAnomalyAlert
from backend.ml.ml_alert_repository import save_ml_alerts, list_ml_alerts


CSV_CONTENT = (
    b"time,source_user,destination_user\n"
    b"100,U1,U2\n"
    b"200,U1,U3\n"
)


class FakeDetector:
    feature_columns = [
        "failure_ratio",
        "failed_attempts",
        "unique_destination_computers",
        "unique_authentication_types",
    ]


def make_alert(user):
    return MLAnomalyAlert(
        source_user=user,
        source_computer="computer_01",
        window_start=300,
        anomaly_score=0.85,
        severity="UNASSESSED",
        message="Unusual authentication activity detected.",
    )


def make_summary(alerts_saved=1):
    return {
        "records_processed": 2,
        "valid_records": 2,
        "total_windows": 1,
        "anomaly_count": alerts_saved,
        "alerts_saved": alerts_saved,
    }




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
def api_test_environment(tmp_path, monkeypatch):
    """Use an isolated database and execute the application lifespan."""

    db_path = tmp_path / "api_processing_runs.db"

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

    monkeypatch.setattr(
        api_module,
        "get_ml_detector",
        lambda: FakeDetector(),
    )

    with TestClient(api_module.app) as client:

        assert (
            api_module.app.state.startup_state.database_path
            == db_path.resolve()
        )

        _authenticate_functional_test_client(client, db_path, tmp_path)


        yield client, db_path


def upload(client, content=CSV_CONTENT, filename="authentication.csv"):
    return client.post(
        "/ml-detection/analyze",
        files={
            "file": (
                filename,
                content,
                "text/csv",
            )
        },
    )


def get_run_rows(db_path):
    with sqlite3.connect(db_path) as connection:
        return connection.execute(
            """
            SELECT file_hash, filename, status, alerts_saved
            FROM ml_processing_runs
            ORDER BY created_at, rowid
            """
        ).fetchall()


def test_api_first_upload_saves_alerts(api_test_environment, monkeypatch):
    client, db_path = api_test_environment

    def fake_pipeline(**kwargs):
        save_ml_alerts(
            [make_alert("first_user")],
            db_path=kwargs["db_path"],
            processing_run_id=kwargs["processing_run_id"],
        )
        return make_summary(1)

    monkeypatch.setattr(
        api_module,
        "run_ml_detection_streaming",
        fake_pipeline,
    )

    response = upload(client)

    assert response.status_code == 200
    assert response.json()["status"] == "success"
    assert response.json()["alerts_saved"] == 1

    alerts = list_ml_alerts(db_path=db_path)
    runs = get_run_rows(db_path)

    assert len(alerts) == 1
    assert alerts[0]["source_user"] == "first_user"
    assert alerts[0]["processing_run_id"] is not None
    assert len(runs) == 1
    assert runs[0][2] == "COMPLETED"


def test_api_same_file_reupload_replaces_previous_alerts(
    api_test_environment,
    monkeypatch,
):
    client, db_path = api_test_environment
    call_count = 0

    def fake_pipeline(**kwargs):
        nonlocal call_count
        call_count += 1

        user = "first_upload_user" if call_count == 1 else "second_upload_user"

        save_ml_alerts(
            [make_alert(user)],
            db_path=kwargs["db_path"],
            processing_run_id=kwargs["processing_run_id"],
        )

        return make_summary(1)

    monkeypatch.setattr(
        api_module,
        "run_ml_detection_streaming",
        fake_pipeline,
    )

    first_response = upload(client)
    second_response = upload(client)

    assert first_response.status_code == 200
    assert second_response.status_code == 200
    assert call_count == 2

    alerts = list_ml_alerts(db_path=db_path)
    runs = get_run_rows(db_path)

    assert len(alerts) == 1
    assert alerts[0]["source_user"] == "second_upload_user"

    assert len(runs) == 2
    assert runs[0][2] == "REPLACED"
    assert runs[1][2] == "COMPLETED"


def test_api_different_file_preserves_previous_alerts(
    api_test_environment,
    monkeypatch,
):
    client, db_path = api_test_environment

    def fake_pipeline(**kwargs):
        user = (
            "first_file_user"
            if kwargs["processing_run_id"] == first_run_id[0]
            else "second_file_user"
        )

        save_ml_alerts(
            [make_alert(user)],
            db_path=kwargs["db_path"],
            processing_run_id=kwargs["processing_run_id"],
        )

        return make_summary(1)

    first_run_id = [None]

    original_pipeline = fake_pipeline

    def capture_first_run(**kwargs):
        if first_run_id[0] is None:
            first_run_id[0] = kwargs["processing_run_id"]
        return original_pipeline(**kwargs)

    monkeypatch.setattr(
        api_module,
        "run_ml_detection_streaming",
        capture_first_run,
    )

    first_response = upload(client, CSV_CONTENT, "first.csv")

    different_content = (
        b"time,source_user,destination_user\n"
        b"500,U5,U6\n"
    )

    second_response = upload(
        client,
        different_content,
        "second.csv",
    )

    assert first_response.status_code == 200
    assert second_response.status_code == 200

    alerts = list_ml_alerts(db_path=db_path)
    runs = get_run_rows(db_path)

    assert len(alerts) == 2
    assert {alert["source_user"] for alert in alerts} == {
        "first_file_user",
        "second_file_user",
    }

    assert len(runs) == 2
    assert all(run[2] == "COMPLETED" for run in runs)


def test_api_failed_reupload_preserves_previous_successful_alerts(
    api_test_environment,
    monkeypatch,
):
    client, db_path = api_test_environment
    call_count = 0

    def fake_pipeline(**kwargs):
        nonlocal call_count
        call_count += 1

        if call_count == 1:
            save_ml_alerts(
                [make_alert("previous_successful_user")],
                db_path=kwargs["db_path"],
                processing_run_id=kwargs["processing_run_id"],
            )
            return make_summary(1)

        save_ml_alerts(
            [make_alert("partial_failed_user")],
            db_path=kwargs["db_path"],
            processing_run_id=kwargs["processing_run_id"],
        )

        raise RuntimeError("Simulated streaming failure")

    monkeypatch.setattr(
        api_module,
        "run_ml_detection_streaming",
        fake_pipeline,
    )

    first_response = upload(client)
    failed_response = upload(client)

    assert first_response.status_code == 200
    assert failed_response.status_code == 500

    alerts = list_ml_alerts(db_path=db_path)
    runs = get_run_rows(db_path)

    assert len(alerts) == 1
    assert alerts[0]["source_user"] == "previous_successful_user"

    assert len(runs) == 2
    assert runs[0][2] == "COMPLETED"
    assert runs[1][2] == "FAILED"
