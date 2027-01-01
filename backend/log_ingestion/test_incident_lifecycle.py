import json

import pytest

from backend.log_ingestion.detector import SecurityAlert
from backend.log_ingestion.incident_manager import (
    SecurityIncident,
    correlate_alerts,
    get_incident_by_id,
    load_incidents,
    save_incidents,
    update_incident_status,
)


def make_test_incident():
    alert = SecurityAlert(
        rule="Multiple Failed Logins",
        source_ip="192.168.1.10",
        attempts=5,
        severity="HIGH",
        message="Possible brute-force attack detected",
    )

    return correlate_alerts([alert])[0]


def test_new_incident_starts_open():
    incident = make_test_incident()

    assert incident.status == "OPEN"


def test_open_incident_can_be_investigated():
    incident = make_test_incident()

    update_incident_status(incident, "INVESTIGATING")

    assert incident.status == "INVESTIGATING"


def test_investigating_incident_can_be_resolved():
    incident = make_test_incident()

    update_incident_status(incident, "INVESTIGATING")
    update_incident_status(incident, "RESOLVED")

    assert incident.status == "RESOLVED"


def test_invalid_status_is_rejected():
    incident = make_test_incident()

    with pytest.raises(ValueError):
        update_incident_status(incident, "INVALID_STATUS")


def test_cannot_resolve_open_incident_directly():
    incident = make_test_incident()

    with pytest.raises(ValueError):
        update_incident_status(incident, "RESOLVED")


def test_resolved_incident_cannot_be_reopened():
    incident = make_test_incident()

    update_incident_status(incident, "INVESTIGATING")
    update_incident_status(incident, "RESOLVED")

    with pytest.raises(ValueError):
        update_incident_status(incident, "OPEN")


def test_incident_can_be_found_by_id():
    incident = make_test_incident()

    found = get_incident_by_id(
        [incident],
        incident.incident_id,
    )

    assert found is incident


def test_unknown_incident_returns_none():
    incident = make_test_incident()

    found = get_incident_by_id(
        [incident],
        "INC-9999",
    )

    assert found is None


def test_incidents_can_be_saved_and_loaded(tmp_path):
    incident = make_test_incident()
    incident_file = tmp_path / "incidents.json"

    save_incidents([incident], incident_file)
    loaded_incidents = load_incidents(incident_file)

    assert len(loaded_incidents) == 1
    assert loaded_incidents[0].incident_id == incident.incident_id
    assert loaded_incidents[0].source_ip == incident.source_ip
    assert loaded_incidents[0].severity == incident.severity
    assert loaded_incidents[0].status == incident.status
    assert loaded_incidents[0].summary == incident.summary
    assert len(loaded_incidents[0].alerts) == 1
    assert loaded_incidents[0].alerts[0].rule == "Multiple Failed Logins"


def test_missing_incident_file_returns_empty_list(tmp_path):
    incident_file = tmp_path / "missing_incidents.json"

    assert load_incidents(incident_file) == []


def test_invalid_json_store_raises_value_error(tmp_path):
    incident_file = tmp_path / "incidents.json"
    incident_file.write_text(
        "{ invalid json",
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="invalid JSON"):
        load_incidents(incident_file)


def test_saved_file_contains_json_list(tmp_path):
    incident = make_test_incident()
    incident_file = tmp_path / "incidents.json"

    save_incidents([incident], incident_file)

    saved_data = json.loads(
        incident_file.read_text(encoding="utf-8")
    )

    assert isinstance(saved_data, list)
    assert saved_data[0]["incident_id"] == incident.incident_id