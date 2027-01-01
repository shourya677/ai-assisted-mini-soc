from backend.security.parser_limits import (
    ParserSecurityError,
    decode_json_object,
    iter_text_records,
    iter_csv_records,
)
from backend.security.streaming_json import iter_json_records

from pathlib import Path
from typing import Iterator

from backend.log_ingestion.parser import (
    SecurityEvent,
    _event_from_record,
    parse_log_line,
)


def iter_log_events(file_path: str | Path) -> Iterator[SecurityEvent]:
    """
    Read security events incrementally.

    Supports:
      - .log and .txt: line-by-line
      - .csv: row-by-row, with headers
      - .json: JSON Lines, single objects and arrays
    """
    path = Path(file_path)
    extension = path.suffix.lower()

    if not path.is_file():
        raise FileNotFoundError("Log file not found.")

    if extension not in {".log", ".txt", ".csv", ".json"}:
        raise ValueError("Unsupported log file extension.")

    if extension in {".log", ".txt"}:
        for line_number, line in enumerate(
            iter_text_records(path),
            start=1,
        ):
            if not line.strip():
                continue

            if line.lstrip().startswith("{"):
                record = decode_json_object(line)

                try:
                    yield _event_from_record(record)
                except (ValueError, TypeError):
                    print(
                        f"Skipping invalid log line {line_number}."
                    )

                continue

            try:
                yield parse_log_line(line)

            except (ValueError, TypeError):
                print(
                    f"Skipping invalid log line {line_number}."
                )

        return

    if extension == ".csv":
        for record_number, record in enumerate(
            iter_csv_records(path),
            start=1,
        ):
            try:
                yield _event_from_record(record)

            except (ValueError, TypeError):
                raise ParserSecurityError(
                    f"Invalid CSV security event at record {record_number}."
                ) from None

        return

    # JSON: bounded streaming objects, arrays and JSON Lines.
    for record_number, record in enumerate(
        iter_json_records(path),
        start=1,
    ):
        try:
            yield _event_from_record(record)
        except ValueError:
            raise ParserSecurityError(
                f"Invalid JSON security event at record {record_number}."
            ) from None
