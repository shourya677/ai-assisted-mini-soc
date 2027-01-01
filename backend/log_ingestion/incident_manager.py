import json
import uuid
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Optional

from backend.log_ingestion.detector import SecurityAlert


DEFAULT_INCIDENT_STORE = (
    Path(__file__).resolve().parent / "incidents.json"
)

VALID_STATUSES = {
    "OPEN",
    "INVESTIGATING",
    "RESOLVED",
}

ALLOWED_TRANSITIONS = {
    "OPEN": {"INVESTIGATING"},
    "INVESTIGATING": {"OPEN", "RESOLVED"},
    "RESOLVED": set(),
}

SEVERITY_RANK = {
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4,
}


@dataclass
class SecurityIncident:
    incident_id: str
    source_ip: str
    severity: str
    alerts: list[SecurityAlert] = field(default_factory=list)
    status: str = "OPEN"
    summary: str = ""
    recommended_action: str = ""


def _generate_incident_id() -> str:
    """Generate a highly collision-resistant incident ID."""

    return f"INC-{uuid.uuid4().hex[:12].upper()}"


def _calculate_severity(alerts: list[SecurityAlert]) -> str:
    """Determine incident severity from correlated alerts."""

    highest_severity = max(
        (
            alert.severity.upper()
            for alert in alerts
        ),
        key=lambda severity: SEVERITY_RANK.get(severity, 0),
        default="LOW",
    )

    has_success_after_failures = any(
        alert.rule == "Successful Login After Failures"
        for alert in alerts
    )

    if has_success_after_failures:
        return "CRITICAL"

    return highest_severity


def _build_summary(alerts: list[SecurityAlert]) -> str:
    """Build a readable incident summary."""

    rules = sorted({alert.rule for alert in alerts})

    return (
        f"{len(alerts)} alert(s) correlated across "
        f"{len(rules)} detection rule(s): "
        + ", ".join(rules)
    )


def _recommended_action(alerts: list[SecurityAlert]) -> str:
    """Provide an investigation-focused recommendation."""

    rules = {alert.rule for alert in alerts}

    if "Successful Login After Failures" in rules:
        return (
            "Investigate the successful login, validate the account "
            "owner, and review authentication logs for suspicious activity."
        )

    if "Possible Password Spraying" in rules:
        return (
            "Review targeted accounts, verify authentication patterns, "
            "and check for additional suspicious login activity."
        )

    if "Multiple Failed Logins" in rules:
        return (
            "Review failed authentication attempts and verify whether "
            "the source IP and targeted account activity are legitimate."
        )

    if "Privilege Escalation Indicator" in rules:
        return (
            "Verify the privilege change against approved administrative "
            "activity and review the associated audit logs."
        )

    return (
        "Review the correlated alerts and investigate the source IP "
        "and associated events."
    )


def correlate_alerts(
    alerts: list[SecurityAlert],
) -> list[SecurityIncident]:
    """
    Group alerts by source IP and create one incident per IP.
    """

    alerts_by_ip: dict[str, list[SecurityAlert]] = {}

    for alert in alerts:
        alerts_by_ip.setdefault(alert.source_ip, []).append(alert)

    incidents = []

    for source_ip, ip_alerts in alerts_by_ip.items():
        incidents.append(
            SecurityIncident(
                incident_id=_generate_incident_id(),
                source_ip=source_ip,
                severity=_calculate_severity(ip_alerts),
                alerts=ip_alerts,
                summary=_build_summary(ip_alerts),
                recommended_action=_recommended_action(ip_alerts),
            )
        )

    return incidents


def update_incident_status(
    incident: SecurityIncident,
    new_status: str,
) -> SecurityIncident:
    """Validate and update an incident's lifecycle status."""

    normalized_status = new_status.strip().upper()

    if normalized_status not in VALID_STATUSES:
        raise ValueError(
            f"Invalid status '{new_status}'. "
            f"Allowed statuses: {', '.join(sorted(VALID_STATUSES))}"
        )

    current_status = incident.status.upper()

    if current_status not in VALID_STATUSES:
        raise ValueError(
            f"Incident has an invalid current status: {incident.status}"
        )

    if normalized_status == current_status:
        return incident

    if normalized_status not in ALLOWED_TRANSITIONS[current_status]:
        raise ValueError(
            f"Cannot transition incident from "
            f"{current_status} to {normalized_status}."
        )

    incident.status = normalized_status

    return incident


def get_incident_by_id(
    incidents: list[SecurityIncident],
    incident_id: str,
) -> Optional[SecurityIncident]:
    """Find an incident by ID."""

    for incident in incidents:
        if incident.incident_id == incident_id:
            return incident

    return None


def _incident_to_dict(incident: SecurityIncident) -> dict:
    """Convert an incident into JSON-compatible data."""

    return {
        "incident_id": incident.incident_id,
        "source_ip": incident.source_ip,
        "severity": incident.severity,
        "status": incident.status,
        "summary": incident.summary,
        "recommended_action": incident.recommended_action,
        "alerts": [
            asdict(alert)
            for alert in incident.alerts
        ],
    }


def save_incidents(
    incidents: list[SecurityIncident],
    file_path: str | Path = DEFAULT_INCIDENT_STORE,
) -> None:
    """Persist the provided incident collection to JSON."""

    path = Path(file_path)
    path.parent.mkdir(parents=True, exist_ok=True)

    data = [
        _incident_to_dict(incident)
        for incident in incidents
    ]

    temporary_path = path.with_suffix(path.suffix + ".tmp")

    try:
        temporary_path.write_text(
            json.dumps(data, indent=2),
            encoding="utf-8",
        )
        temporary_path.replace(path)
    finally:
        if temporary_path.exists():
            temporary_path.unlink()


def load_incidents(
    file_path: str | Path = DEFAULT_INCIDENT_STORE,
) -> list[SecurityIncident]:
    """Load incidents from a JSON file."""

    path = Path(file_path)

    if not path.exists():
        return []

    try:
        data = json.loads(
            path.read_text(encoding="utf-8")
        )
    except json.JSONDecodeError as error:
        raise ValueError(
            f"Incident store contains invalid JSON: {path}"
        ) from error

    if not isinstance(data, list):
        raise ValueError(
            "Incident store must contain a JSON list."
        )

    incidents = []

    for item in data:
        if not isinstance(item, dict):
            raise ValueError(
                "Each stored incident must be a JSON object."
            )

        try:
            alerts = [
                SecurityAlert(**alert_data)
                for alert_data in item["alerts"]
            ]

            incident = SecurityIncident(
                incident_id=item["incident_id"],
                source_ip=item["source_ip"],
                severity=item["severity"],
                alerts=alerts,
                status=item["status"],
                summary=item["summary"],
                recommended_action=item["recommended_action"],
            )

        except (KeyError, TypeError) as error:
            raise ValueError(
                "Incident store contains an invalid incident record."
            ) from error

        if incident.status not in VALID_STATUSES:
            raise ValueError(
                f"Stored incident {incident.incident_id} has "
                f"invalid status: {incident.status}"
            )

        incidents.append(incident)

    return incidents


def append_new_incidents(
    new_incidents: list[SecurityIncident],
    file_path: str | Path = DEFAULT_INCIDENT_STORE,
) -> list[SecurityIncident]:
    """
    Merge new incidents with existing persisted incidents.

    Existing records are retained. A new record is appended only
    if its incident ID is not already present.
    """

    existing_incidents = load_incidents(file_path)

    existing_ids = {
        incident.incident_id
        for incident in existing_incidents
    }

    for incident in new_incidents:
        if incident.incident_id not in existing_ids:
            existing_incidents.append(incident)
            existing_ids.add(incident.incident_id)

    save_incidents(existing_incidents, file_path)

    return existing_incidents


if __name__ == "__main__":
    example_alerts = [
        SecurityAlert(
            rule="Multiple Failed Logins",
            source_ip="192.168.1.10",
            attempts=5,
            severity="HIGH",
            message="Possible brute-force attack detected",
        ),
        SecurityAlert(
            rule="Successful Login After Failures",
            source_ip="192.168.1.10",
            attempts=3,
            severity="HIGH",
            message="Successful login followed recent failures",
        ),
    ]

    for incident in correlate_alerts(example_alerts):
        print("\nINCIDENT")
        print("Incident ID:", incident.incident_id)
        print("Source IP:", incident.source_ip)
        print("Severity:", incident.severity)
        print("Status:", incident.status)
        print("Summary:", incident.summary)
        print("Recommended Action:", incident.recommended_action)