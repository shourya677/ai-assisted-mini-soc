import pytest

from backend.database.init_db import initialize_database
from backend.log_ingestion.detector import SecurityAlert
from backend.log_ingestion.incident_manager import (
    SecurityIncident,
    correlate_alerts,
)
from backend.log_ingestion.incident_repository import (
    append_new_incidents,
    load_incidents,
    update_incident_status_in_db,
)


@pytest.fixture
def test_db(tmp_path):
    """Create an isolated SQLite database for each test."""

    db_path = tmp_path / "test_soc.db"
    initialize_database(db_path)

    return db_path


def make_test_incident():
    """Create a sample incident with one security alert."""

    alert = SecurityAlert(
        rule="Multiple Failed Logins",
        source_ip="192.168.1.10",
        attempts=5,
        severity="HIGH",
        message="Possible brute-force attack detected",
    )

    return correlate_alerts([alert])[0]


def test_load_empty_incidents(test_db):
    incidents = load_incidents(test_db)

    assert incidents == []


def test_save_and_load_incident(test_db):
    incident = make_test_incident()

    saved_incidents = append_new_incidents(
        [incident],
        test_db,
    )

    assert len(saved_incidents) == 1
    assert saved_incidents[0].incident_id == incident.incident_id
    assert saved_incidents[0].source_ip == incident.source_ip
    assert saved_incidents[0].severity == incident.severity
    assert saved_incidents[0].status == "OPEN"
    assert len(saved_incidents[0].alerts) == 1
    assert (
        saved_incidents[0].alerts[0].rule
        == "Multiple Failed Logins"
    )


def test_duplicate_incident_is_not_inserted(test_db):
    incident = make_test_incident()

    append_new_incidents([incident], test_db)
    append_new_incidents([incident], test_db)

    incidents = load_incidents(test_db)

    assert len(incidents) == 1
    assert incidents[0].incident_id == incident.incident_id
    assert len(incidents[0].alerts) == 1


def test_update_incident_status(test_db):
    incident = make_test_incident()

    append_new_incidents([incident], test_db)

    updated = update_incident_status_in_db(
        incident.incident_id,
        "INVESTIGATING",
        test_db,
    )

    assert updated.status == "INVESTIGATING"

    loaded = load_incidents(test_db)

    assert loaded[0].status == "INVESTIGATING"


def test_resolve_investigating_incident(test_db):
    incident = make_test_incident()

    append_new_incidents([incident], test_db)

    update_incident_status_in_db(
        incident.incident_id,
        "INVESTIGATING",
        test_db,
    )

    updated = update_incident_status_in_db(
        incident.incident_id,
        "RESOLVED",
        test_db,
    )

    assert updated.status == "RESOLVED"


def test_invalid_status_transition_is_rejected(test_db):
    incident = make_test_incident()

    append_new_incidents([incident], test_db)

    with pytest.raises(ValueError, match="Cannot transition"):
        update_incident_status_in_db(
            incident.incident_id,
            "RESOLVED",
            test_db,
        )

    loaded = load_incidents(test_db)

    assert loaded[0].status == "OPEN"


def test_unknown_incident_raises_lookup_error(test_db):
    with pytest.raises(LookupError, match="not found"):
        update_incident_status_in_db(
            "INC-UNKNOWN",
            "INVESTIGATING",
            test_db,
        )


def test_multiple_incidents_are_saved(test_db):
    first = make_test_incident()

    second_alert = SecurityAlert(
        rule="Possible Port Scanning",
        source_ip="192.168.1.20",
        attempts=10,
        severity="HIGH",
        message="Possible port scanning detected",
    )

    second = correlate_alerts([second_alert])[0]

    append_new_incidents(
        [first, second],
        test_db,
    )

    incidents = load_incidents(test_db)

    assert len(incidents) == 2

    incident_ids = {
        incident.incident_id for incident in incidents
    }

    assert incident_ids == {
        first.incident_id,
        second.incident_id,
    }


def test_incident_alert_relationship_is_preserved(test_db):
    incident = make_test_incident()

    append_new_incidents([incident], test_db)

    loaded = load_incidents(test_db)

    assert len(loaded) == 1
    assert len(loaded[0].alerts) == 1
    assert loaded[0].alerts[0].source_ip == "192.168.1.10"
    assert loaded[0].alerts[0].attempts == 5
