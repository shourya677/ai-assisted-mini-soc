import sqlite3

import pytest

from backend.database.init_db import initialize_database
from backend.ml.alert_generator import MLAnomalyAlert
from backend.ml.ml_alert_repository import save_ml_alerts, list_ml_alerts
from backend.ml.ml_processing_run_repository import (
    ProcessingRunAlreadyActiveError,
    create_processing_run,
    finalize_processing_run,
    fail_processing_run,
)


@pytest.fixture
def test_db(tmp_path):
    db_path = tmp_path / "processing_runs_test.db"
    initialize_database(db_path)
    return db_path


def create_alert(user="user_01", computer="computer_01", window=300):
    return MLAnomalyAlert(
        source_user=user,
        source_computer=computer,
        window_start=window,
        anomaly_score=0.85,
        severity="UNASSESSED",
        message="Unusual authentication activity detected.",
    )


def summary(alerts_saved=1):
    return {
        "records_processed": 100,
        "valid_records": 95,
        "total_windows": 20,
        "anomaly_count": alerts_saved,
        "alerts_saved": alerts_saved,
    }


def get_run(db_path, run_id):
    with sqlite3.connect(db_path) as connection:
        return connection.execute(
            "SELECT * FROM ml_processing_runs WHERE id = ?",
            (run_id,),
        ).fetchone()


def count_alerts(db_path, processing_run_id=None):
    with sqlite3.connect(db_path) as connection:
        if processing_run_id is None:
            return connection.execute(
                "SELECT COUNT(*) FROM ml_alerts"
            ).fetchone()[0]

        return connection.execute(
            "SELECT COUNT(*) FROM ml_alerts WHERE processing_run_id = ?",
            (processing_run_id,),
        ).fetchone()[0]


def test_first_upload_saves_alerts_and_completes_run(test_db):
    run_id = create_processing_run("hash_A", "first.csv", test_db)

    alert_ids = save_ml_alerts(
        [create_alert()],
        db_path=test_db,
        processing_run_id=run_id,
    )

    finalize_processing_run(run_id, summary(), test_db)

    run = get_run(test_db, run_id)

    assert len(alert_ids) == 1
    assert run[3] == "COMPLETED"
    assert run[4] == 100
    assert run[5] == 95
    assert count_alerts(test_db, run_id) == 1


def test_same_file_reupload_replaces_previous_alerts(test_db):
    first_run = create_processing_run("hash_A", "first.csv", test_db)

    save_ml_alerts(
        [create_alert("old_user")],
        db_path=test_db,
        processing_run_id=first_run,
    )
    finalize_processing_run(first_run, summary(), test_db)

    second_run = create_processing_run("hash_A", "renamed.csv", test_db)

    save_ml_alerts(
        [create_alert("new_user"), create_alert("new_user_2", window=600)],
        db_path=test_db,
        processing_run_id=second_run,
    )
    finalize_processing_run(
        second_run,
        summary(alerts_saved=2),
        test_db,
    )

    alerts = list_ml_alerts(db_path=test_db)

    assert count_alerts(test_db, first_run) == 0
    assert count_alerts(test_db, second_run) == 2
    assert len(alerts) == 2
    assert get_run(test_db, first_run)[3] == "REPLACED"
    assert get_run(test_db, second_run)[3] == "COMPLETED"


def test_different_file_preserves_previous_alerts(test_db):
    first_run = create_processing_run("hash_A", "first.csv", test_db)

    save_ml_alerts(
        [create_alert("first_user")],
        db_path=test_db,
        processing_run_id=first_run,
    )
    finalize_processing_run(first_run, summary(), test_db)

    second_run = create_processing_run("hash_B", "second.csv", test_db)

    save_ml_alerts(
        [create_alert("second_user")],
        db_path=test_db,
        processing_run_id=second_run,
    )
    finalize_processing_run(second_run, summary(), test_db)

    assert count_alerts(test_db, first_run) == 1
    assert count_alerts(test_db, second_run) == 1
    assert get_run(test_db, first_run)[3] == "COMPLETED"
    assert get_run(test_db, second_run)[3] == "COMPLETED"


def test_failed_reupload_preserves_previous_successful_alerts(test_db):
    first_run = create_processing_run("hash_A", "first.csv", test_db)

    save_ml_alerts(
        [create_alert("successful_user")],
        db_path=test_db,
        processing_run_id=first_run,
    )
    finalize_processing_run(first_run, summary(), test_db)

    failed_run = create_processing_run("hash_A", "first.csv", test_db)

    save_ml_alerts(
        [create_alert("partial_user")],
        db_path=test_db,
        processing_run_id=failed_run,
    )

    fail_processing_run(failed_run, test_db)

    assert count_alerts(test_db, first_run) == 1
    assert count_alerts(test_db, failed_run) == 0
    assert get_run(test_db, first_run)[3] == "COMPLETED"
    assert get_run(test_db, failed_run)[3] == "FAILED"


def test_concurrent_same_file_processing_is_rejected(test_db):
    first_run = create_processing_run("hash_A", "first.csv", test_db)

    with pytest.raises(ProcessingRunAlreadyActiveError):
        create_processing_run("hash_A", "first.csv", test_db)

    # A different file is still allowed.
    second_run = create_processing_run("hash_B", "second.csv", test_db)

    assert get_run(test_db, first_run)[3] == "PROCESSING"
    assert get_run(test_db, second_run)[3] == "PROCESSING"


def test_completed_file_can_be_processed_again(test_db):
    first_run = create_processing_run("hash_A", "first.csv", test_db)
    finalize_processing_run(first_run, summary(alerts_saved=0), test_db)

    second_run = create_processing_run("hash_A", "first.csv", test_db)

    assert first_run != second_run
    assert get_run(test_db, second_run)[3] == "PROCESSING"


def test_legacy_alerts_without_run_id_are_preserved(test_db):
    # Simulate an alert created before processing-run tracking existed.
    save_ml_alerts([create_alert("legacy_user")], db_path=test_db)

    first_run = create_processing_run("hash_A", "first.csv", test_db)
    save_ml_alerts(
        [create_alert("new_user")],
        db_path=test_db,
        processing_run_id=first_run,
    )
    finalize_processing_run(first_run, summary(), test_db)

    alerts = list_ml_alerts(db_path=test_db)

    assert len(alerts) == 2
    assert any(alert["source_user"] == "legacy_user" for alert in alerts)
    assert count_alerts(test_db, first_run) == 1


def test_failed_run_removes_only_its_partial_alerts(test_db):
    run_id = create_processing_run("hash_A", "first.csv", test_db)

    save_ml_alerts(
        [create_alert("partial_1"), create_alert("partial_2", window=600)],
        db_path=test_db,
        processing_run_id=run_id,
    )

    assert count_alerts(test_db, run_id) == 2

    fail_processing_run(run_id, test_db)

    assert count_alerts(test_db, run_id) == 0
    assert get_run(test_db, run_id)[3] == "FAILED"
