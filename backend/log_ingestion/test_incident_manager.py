from backend.log_ingestion.detector import SecurityAlert
from backend.log_ingestion.incident_manager import correlate_alerts


def make_alert(
    rule: str,
    source_ip: str,
    severity: str = "HIGH",
    attempts: int = 3,
) -> SecurityAlert:
    return SecurityAlert(
        rule=rule,
        source_ip=source_ip,
        attempts=attempts,
        severity=severity,
        message=f"Test alert: {rule}",
    )


def test_correlate_alerts_from_same_ip():
    alerts = [
        make_alert("Multiple Failed Logins", "192.168.1.10"),
        make_alert(
            "Successful Login After Failures",
            "192.168.1.10",
        ),
    ]

    incidents = correlate_alerts(alerts)

    assert len(incidents) == 1
    assert incidents[0].source_ip == "192.168.1.10"
    assert len(incidents[0].alerts) == 2


def test_different_ips_create_separate_incidents():
    alerts = [
        make_alert("Multiple Failed Logins", "192.168.1.10"),
        make_alert("Multiple Failed Logins", "192.168.1.20"),
    ]

    incidents = correlate_alerts(alerts)

    assert len(incidents) == 2

    incident_ips = {
        incident.source_ip for incident in incidents
    }

    assert incident_ips == {
        "192.168.1.10",
        "192.168.1.20",
    }


def test_success_after_failures_escalates_severity():
    alerts = [
        make_alert(
            "Multiple Failed Logins",
            "192.168.1.10",
            severity="HIGH",
        ),
        make_alert(
            "Successful Login After Failures",
            "192.168.1.10",
            severity="HIGH",
        ),
    ]

    incidents = correlate_alerts(alerts)

    assert incidents[0].severity == "CRITICAL"


def test_incident_status_is_open():
    alerts = [
        make_alert("Multiple Failed Logins", "192.168.1.10"),
    ]

    incidents = correlate_alerts(alerts)

    assert incidents[0].status == "OPEN"


def test_incident_contains_summary_and_recommendation():
    alerts = [
        make_alert("Multiple Failed Logins", "192.168.1.10"),
    ]

    incidents = correlate_alerts(alerts)

    assert incidents[0].summary
    assert incidents[0].recommended_action


def test_empty_alert_list_returns_no_incidents():
    incidents = correlate_alerts([])

    assert incidents == []


def test_incident_ids_are_unique():
    alerts = [
        make_alert("Multiple Failed Logins", "192.168.1.10"),
        make_alert("Multiple Failed Logins", "192.168.1.20"),
    ]

    incidents = correlate_alerts(alerts)

    incident_ids = [
        incident.incident_id for incident in incidents
    ]

    assert len(incident_ids) == len(set(incident_ids))