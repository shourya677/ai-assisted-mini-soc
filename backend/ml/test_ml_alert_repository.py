import pytest

from backend.database.init_db import initialize_database
from backend.ml.alert_generator import MLAnomalyAlert
from backend.ml.ml_alert_repository import (
    save_ml_alerts,
    list_ml_alerts,
    get_ml_alert,
)


@pytest.fixture
def test_db(tmp_path):
    db_path = tmp_path / "test_soc.db"
    initialize_database(db_path)
    return db_path


def create_alert(
    source_user="user_01",
    source_computer="computer_01",
    window_start=300,
    anomaly_score=0.75,
):
    return MLAnomalyAlert(
        source_user=source_user,
        source_computer=source_computer,
        window_start=window_start,
        anomaly_score=anomaly_score,
        severity="UNASSESSED",
        message="Unusual authentication activity detected.",
    )


def test_save_single_ml_alert(test_db):
    alert = create_alert()

    alert_ids = save_ml_alerts([alert], db_path=test_db)

    assert len(alert_ids) == 1
    assert alert_ids[0] > 0


def test_save_multiple_ml_alerts(test_db):
    alerts = [
        create_alert("user_01", "computer_01"),
        create_alert("user_02", "computer_02", 600),
    ]

    alert_ids = save_ml_alerts(alerts, db_path=test_db)

    assert len(alert_ids) == 2


def test_list_ml_alerts(test_db):
    save_ml_alerts(
        [create_alert(), create_alert("user_02", "computer_02")],
        db_path=test_db,
    )

    alerts = list_ml_alerts(db_path=test_db)

    assert len(alerts) == 2
    assert alerts[0]["source_user"] == "user_02"


def test_filter_ml_alerts_by_source_user(test_db):
    save_ml_alerts(
        [
            create_alert("user_01"),
            create_alert("user_02"),
        ],
        db_path=test_db,
    )

    alerts = list_ml_alerts(
        source_user="user_01",
        db_path=test_db,
    )

    assert len(alerts) == 1
    assert alerts[0]["source_user"] == "user_01"


def test_filter_ml_alerts_by_source_computer(test_db):
    save_ml_alerts(
        [
            create_alert("user_01", "computer_01"),
            create_alert("user_02", "computer_02"),
        ],
        db_path=test_db,
    )

    alerts = list_ml_alerts(
        source_computer="computer_02",
        db_path=test_db,
    )

    assert len(alerts) == 1
    assert alerts[0]["source_computer"] == "computer_02"


def test_get_ml_alert_by_id(test_db):
    alert_ids = save_ml_alerts(
        [create_alert()],
        db_path=test_db,
    )

    alert = get_ml_alert(alert_ids[0], db_path=test_db)

    assert alert is not None
    assert alert["id"] == alert_ids[0]
    assert alert["severity"] == "UNASSESSED"


def test_get_nonexistent_ml_alert(test_db):
    alert = get_ml_alert(999, db_path=test_db)

    assert alert is None


def test_save_empty_alert_list(test_db):
    result = save_ml_alerts([], db_path=test_db)

    assert result == []


def test_save_rejects_invalid_input(test_db):
    with pytest.raises(TypeError):
        save_ml_alerts("invalid", db_path=test_db)


def test_save_rejects_wrong_alert_type(test_db):
    with pytest.raises(TypeError):
        save_ml_alerts(["invalid alert"], db_path=test_db)


def test_list_rejects_invalid_limit(test_db):
    with pytest.raises(ValueError):
        list_ml_alerts(limit=0, db_path=test_db)


def test_list_rejects_negative_offset(test_db):
    with pytest.raises(ValueError):
        list_ml_alerts(offset=-1, db_path=test_db)


def test_get_rejects_invalid_alert_id(test_db):
    with pytest.raises(ValueError):
        get_ml_alert(0, db_path=test_db)
