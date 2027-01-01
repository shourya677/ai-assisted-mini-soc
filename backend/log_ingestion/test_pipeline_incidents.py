from backend.log_ingestion.pipeline import (
    process_log_file,
    process_log_file_with_incidents,
)


SAMPLE_LOG = "backend/log_ingestion/sample_security.log"


def test_pipeline_returns_alerts_and_incidents():
    alerts, incidents = process_log_file_with_incidents(SAMPLE_LOG)

    assert len(alerts) > 0
    assert len(incidents) > 0


def test_incidents_contain_correlated_alerts():
    alerts, incidents = process_log_file_with_incidents(SAMPLE_LOG)

    assert len(alerts) > 0
    assert len(incidents) > 0

    all_incident_alerts = [
        alert
        for incident in incidents
        for alert in incident.alerts
    ]

    assert all_incident_alerts == alerts


def test_incident_contains_source_ip():
    _, incidents = process_log_file_with_incidents(SAMPLE_LOG)

    assert len(incidents) > 0

    for incident in incidents:
        assert incident.source_ip
        assert incident.incident_id
        assert incident.severity


def test_original_pipeline_function_still_returns_alerts():
    alerts = process_log_file(SAMPLE_LOG)

    assert isinstance(alerts, list)
    assert len(alerts) > 0


def test_no_alerts_produce_no_incidents(tmp_path):
    log_file = tmp_path / "no_alerts.log"

    log_file.write_text(
        "2026-01-01 10:00:00 INFO User logged out\n",
        encoding="utf-8",
    )

    alerts, incidents = process_log_file_with_incidents(str(log_file))

    assert alerts == []
    assert incidents == []