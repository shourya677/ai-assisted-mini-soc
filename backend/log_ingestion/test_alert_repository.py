import pytest

from backend.database.init_db import initialize_database
from backend.log_ingestion.detector import SecurityAlert
from backend.log_ingestion.alert_repository import (
    save_alerts,
    get_alert,
    list_alerts,
    update_alert_status,
    get_alert_stats,
)


@pytest.fixture
def db_path(tmp_path):
    path = tmp_path / "test_soc.db"
    initialize_database(path)
    return path


@pytest.fixture
def sample_alerts():
    return [
        SecurityAlert(
            rule="Multiple Failed Logins",
            source_ip="192.168.1.10",
            attempts=5,
            severity="HIGH",
            message="Multiple failed logins detected",
        ),
        SecurityAlert(
            rule="Possible Password Spraying",
            source_ip="192.168.1.20",
            attempts=6,
            severity="MEDIUM",
            message="Password spraying detected",
        ),
        SecurityAlert(
            rule="Possible Port Scanning",
            source_ip="192.168.1.30",
            attempts=10,
            severity="HIGH",
            message="Possible port scanning detected",
        ),
    ]


def test_save_alerts(db_path, sample_alerts):
    ids = save_alerts(sample_alerts, db_path)

    assert len(ids) == 3
    assert len(set(ids)) == 3


def test_get_alert(db_path, sample_alerts):
    ids = save_alerts(sample_alerts, db_path)

    alert = get_alert(ids[0], db_path)

    assert alert is not None
    assert alert["id"] == ids[0]
    assert alert["rule"] == "Multiple Failed Logins"
    assert alert["status"] == "OPEN"


def test_get_unknown_alert(db_path):
    assert get_alert(999, db_path) is None


def test_list_all_alerts(db_path, sample_alerts):
    save_alerts(sample_alerts, db_path)

    alerts = list_alerts(db_path=db_path)

    assert len(alerts) == 3


def test_filter_alerts_by_severity(db_path, sample_alerts):
    save_alerts(sample_alerts, db_path)

    alerts = list_alerts(
        severity="HIGH",
        db_path=db_path,
    )

    assert len(alerts) == 2
    assert all(alert["severity"] == "HIGH" for alert in alerts)


def test_filter_alerts_by_source_ip(db_path, sample_alerts):
    save_alerts(sample_alerts, db_path)

    alerts = list_alerts(
        source_ip="192.168.1.20",
        db_path=db_path,
    )

    assert len(alerts) == 1
    assert alerts[0]["source_ip"] == "192.168.1.20"


def test_alert_pagination(db_path, sample_alerts):
    save_alerts(sample_alerts, db_path)

    first_page = list_alerts(
        limit=2,
        offset=0,
        db_path=db_path,
    )

    second_page = list_alerts(
        limit=2,
        offset=2,
        db_path=db_path,
    )

    assert len(first_page) == 2
    assert len(second_page) == 1


def test_update_alert_status(db_path, sample_alerts):
    ids = save_alerts(sample_alerts, db_path)

    updated = update_alert_status(
        ids[0],
        "ACKNOWLEDGED",
        db_path,
    )

    assert updated["status"] == "ACKNOWLEDGED"


def test_resolve_acknowledged_alert(db_path, sample_alerts):
    ids = save_alerts(sample_alerts, db_path)

    update_alert_status(ids[0], "ACKNOWLEDGED", db_path)

    updated = update_alert_status(
        ids[0],
        "RESOLVED",
        db_path,
    )

    assert updated["status"] == "RESOLVED"


def test_invalid_status_transition(db_path, sample_alerts):
    ids = save_alerts(sample_alerts, db_path)

    # Invalid status name must be rejected.
    with pytest.raises(ValueError):
        update_alert_status(
            ids[0],
            "INVALID",
            db_path,
        )

    # ACKNOWLEDGED -> OPEN is not an allowed transition.
    update_alert_status(
        ids[0],
        "ACKNOWLEDGED",
        db_path,
    )

    with pytest.raises(ValueError):
        update_alert_status(
            ids[0],
            "OPEN",
            db_path,
        )

    assert get_alert(ids[0], db_path)["status"] == "ACKNOWLEDGED"


def test_resolved_alert_cannot_reopen(db_path, sample_alerts):
    ids = save_alerts(sample_alerts, db_path)

    update_alert_status(ids[0], "RESOLVED", db_path)

    with pytest.raises(ValueError):
        update_alert_status(ids[0], "OPEN", db_path)


def test_unknown_alert_status_update(db_path):
    with pytest.raises(LookupError):
        update_alert_status(999, "ACKNOWLEDGED", db_path)


def test_invalid_pagination(db_path):
    with pytest.raises(ValueError):
        list_alerts(limit=0, db_path=db_path)

    with pytest.raises(ValueError):
        list_alerts(offset=-1, db_path=db_path)


def test_alert_statistics(db_path, sample_alerts):
    ids = save_alerts(sample_alerts, db_path)

    update_alert_status(ids[0], "ACKNOWLEDGED", db_path)
    update_alert_status(ids[1], "RESOLVED", db_path)

    stats = get_alert_stats(db_path)

    assert stats == {
        "total": 3,
        "open": 1,
        "acknowledged": 1,
        "resolved": 1,
        "high": 2,
        "medium": 1,
        "low": 0,
    }
