
import json
from pathlib import Path

from backend.log_ingestion.reader import read_log_file
from backend.log_ingestion.parser import (
    parse_log_line,
    parse_csv_logs,
    parse_json_logs,
)
from backend.log_ingestion.detector import (
    SecurityAlert,
    detect_brute_force,
)
from backend.log_ingestion.incident_manager import (
    SecurityIncident,
    correlate_alerts,
)
from backend.log_ingestion.incident_repository import (
    append_new_incidents,
)


def _parse_log_file(file_path: str):
    """Read and parse a supported security log file."""

    path = Path(file_path)
    raw_logs = read_log_file(file_path)

    events = []
    extension = path.suffix.lower()

    try:
        if extension == ".csv":
            events = parse_csv_logs("\n".join(raw_logs))

        elif extension == ".json":
            events = parse_json_logs("\n".join(raw_logs))

        else:
            for line in raw_logs:
                try:
                    events.append(parse_log_line(line))
                except ValueError as error:
                    print(f"Skipping invalid log: {error}")

    except (ValueError, json.JSONDecodeError) as error:
        print(f"Unable to parse {extension} file: {error}")

    return events


def process_log_file(file_path: str) -> list[SecurityAlert]:
    """
    Process a log file and return detected security alerts.

    Existing return behaviour is preserved.
    """

    events = _parse_log_file(file_path)

    return detect_brute_force(events)


def process_log_file_with_incidents(
    file_path: str,
    persist: bool = False,
) -> tuple[list[SecurityAlert], list[SecurityIncident]]:
    """
    Process a log file and return alerts and generated incidents.

    If persist=True, save newly generated incidents and their
    associated alerts in the SQLite database.

    If persist=False, do not write anything to the database.
    """

    events = _parse_log_file(file_path)

    alerts = detect_brute_force(events)

    incidents = correlate_alerts(alerts)

    if persist and incidents:
        append_new_incidents(incidents)

    return alerts, incidents


if __name__ == "__main__":
    log_file = "backend/log_ingestion/sample_security.log"

    alerts, incidents = process_log_file_with_incidents(
        log_file,
        persist=True,
    )

    if not alerts:
        print("No security alerts detected.")

    for alert in alerts:
        print("\nSECURITY ALERT")
        print("Rule:", alert.rule)
        print("Source IP:", alert.source_ip)
        print("Attempts:", alert.attempts)
        print("Severity:", alert.severity)
        print("Message:", alert.message)

    if not incidents:
        print("\nNo incidents created.")

    for incident in incidents:
        print("\n" + "=" * 45)
        print("SECURITY INCIDENT")
        print("=" * 45)
        print("Incident ID:", incident.incident_id)
        print("Source IP:", incident.source_ip)
        print("Severity:", incident.severity)
        print("Status:", incident.status)
        print("Summary:", incident.summary)
        print("Recommended Action:", incident.recommended_action)

        print("Correlated Alerts:")

        for alert in incident.alerts:
            print(f"- {alert.rule}: {alert.message}")
