
from dataclasses import dataclass
from datetime import datetime
import csv
import json
from typing import Any


@dataclass
class SecurityEvent:
    timestamp: datetime
    event_type: str
    username: str = ""
    source_ip: str = ""
    destination_ip: str = ""
    destination_port: int | None = None
    protocol: str = ""


def _get_value(
    record: dict[str, Any],
    *keys: str,
    required: bool = True,
    default: str = "",
) -> str:
    """Return the first matching, non-empty field value."""
    normalized = {
        str(key).strip().lower(): value
        for key, value in record.items()
    }

    for key in keys:
        value = normalized.get(key.lower())

        if value is not None and str(value).strip():
            return str(value).strip()

    if required:
        raise ValueError(
            f"Missing required field. Expected one of: {keys}"
        )

    return default


def _parse_timestamp(value: str) -> datetime:
    """Parse common security-log timestamp formats."""
    value = value.strip()

    formats = (
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%dT%H:%M:%S.%f",
        "%Y-%m-%d %H:%M:%S.%f",
    )

    for timestamp_format in formats:
        try:
            return datetime.strptime(value, timestamp_format)
        except ValueError:
            continue

    try:
        return datetime.fromisoformat(
            value.replace("Z", "+00:00")
        )
    except ValueError as exc:
        raise ValueError(
            f"Invalid timestamp: {value}"
        ) from exc


def _event_from_record(
    record: dict[str, Any],
) -> SecurityEvent:
    """Convert a CSV or JSON record into a SecurityEvent."""
    timestamp = _parse_timestamp(
        _get_value(record, "timestamp", "time", "datetime")
    )

    event_type = _get_value(
        record, "event_type", "event", "type"
    ).upper()

    source_ip = _get_value(
        record,
        "source_ip",
        "src_ip",
        "ip",
        "source_address",
    )

    # Authentication events require a username.
    # Network events may not have one.
    username = _get_value(
        record,
        "username",
        "user",
        "account",
        required=False,
    )

    destination_ip = _get_value(
        record,
        "destination_ip",
        "dest_ip",
        "dst_ip",
        "destination_address",
        required=False,
    )

    destination_port_value = _get_value(
        record,
        "destination_port",
        "dest_port",
        "dst_port",
        "dport",
        required=False,
    )

    destination_port = None

    if destination_port_value:
        try:
            destination_port = int(destination_port_value)
        except ValueError as exc:
            raise ValueError(
                f"Invalid destination port: "
                f"{destination_port_value}"
            ) from exc

        if not 1 <= destination_port <= 65535:
            raise ValueError(
                f"Destination port must be between 1 and 65535: "
                f"{destination_port}"
            )

    protocol = _get_value(
        record,
        "protocol",
        "proto",
        required=False,
    ).upper()

    return SecurityEvent(
        timestamp=timestamp,
        event_type=event_type,
        username=username,
        source_ip=source_ip,
        destination_ip=destination_ip,
        destination_port=destination_port,
        protocol=protocol,
    )


def parse_log_line(line: str) -> SecurityEvent:
    """
    Parse text logs, JSON objects, or CSV rows.

    Authentication example:
    2026-08-19 18:00:01 LOGIN_FAILED user=admin ip=192.168.1.10

    Network example:
    2026-08-19 18:00:01 NETWORK_CONNECTION
    src_ip=192.168.1.10 dst_ip=192.168.1.20
    dst_port=22 protocol=TCP
    """
    line = line.strip()

    if not line:
        raise ValueError("Log line cannot be empty")

    if line.startswith("{"):
        try:
            record = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError(
                f"Invalid JSON log record: {exc}"
            ) from exc

        if not isinstance(record, dict):
            raise ValueError("JSON log record must be an object")

        return _event_from_record(record)

    if "," in line:
        try:
            values = next(
                csv.reader([line], strict=True)
            )
        except csv.Error as exc:
            raise ValueError(
                f"Invalid CSV log record: {exc}"
            ) from exc

        if len(values) == 4:
            record = {
                "timestamp": values[0],
                "event_type": values[1],
                "username": values[2],
                "source_ip": values[3],
            }
        else:
            raise ValueError(
                "CSV row must contain four fields for the "
                "legacy format, or use the CSV header parser "
                "for network records"
            )

        return _event_from_record(record)

    parts = line.split()

    if len(parts) < 3:
        raise ValueError(f"Invalid log format: {line}")

    timestamp = _parse_timestamp(
        f"{parts[0]} {parts[1]}"
    )

    event_type = parts[2].upper()

    fields = {}

    for part in parts[3:]:
        if "=" in part:
            key, value = part.split("=", 1)
            fields[key.strip().lower()] = value.strip()

    record = {
        "timestamp": timestamp.isoformat(),
        "event_type": event_type,
        **fields,
    }

    # Preserve compatibility with existing text-log aliases.
    if "user" not in record and "username" not in record:
        if "account" in record:
            record["username"] = record["account"]

    return _event_from_record(record)


def parse_csv_logs(content: str) -> list[SecurityEvent]:
    """Parse CSV text containing a header row."""
    reader = csv.DictReader(content.splitlines())

    if not reader.fieldnames:
        raise ValueError(
            "CSV log file must contain a header row"
        )

    events = []

    for line_number, row in enumerate(reader, start=2):
        if not row or not any(
            value for value in row.values() if value
        ):
            continue

        try:
            events.append(_event_from_record(row))
        except (ValueError, TypeError) as exc:
            raise ValueError(
                f"Invalid CSV record at line "
                f"{line_number}: {exc}"
            ) from exc

    return events


def parse_json_logs(content: str) -> list[SecurityEvent]:
    """Parse a JSON object, array, or JSON Lines content."""
    try:
        data = json.loads(content)
    except json.JSONDecodeError:
        events = []

        for line_number, line in enumerate(
            content.splitlines(), start=1
        ):
            if not line.strip():
                continue

            try:
                record = json.loads(line)

                if not isinstance(record, dict):
                    raise ValueError(
                        "Each JSON log record must be an object"
                    )

                events.append(_event_from_record(record))

            except (json.JSONDecodeError, ValueError, TypeError) as exc:
                raise ValueError(
                    f"Invalid JSON record at line "
                    f"{line_number}: {exc}"
                ) from exc

        return events

    records = data if isinstance(data, list) else [data]

    if not all(isinstance(record, dict) for record in records):
        raise ValueError(
            "JSON log data must contain objects"
        )

    return [
        _event_from_record(record)
        for record in records
    ]


if __name__ == "__main__":
    sample = (
        "2026-08-19 18:00:01 "
        "LOGIN_FAILED user=admin ip=192.168.1.10"
    )

    event = parse_log_line(sample)

    print("Timestamp:", event.timestamp)
    print("Event type:", event.event_type)
    print("Username:", event.username)
    print("Source IP:", event.source_ip)
