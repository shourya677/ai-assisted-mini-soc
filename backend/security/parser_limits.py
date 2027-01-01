"""Resource-bounded parsing primitives for untrusted uploads."""

import csv
import json
import math
from pathlib import Path
from typing import BinaryIO, Iterator


KIB = 1024
MIB = 1024 * KIB

MAX_LOG_RECORD_BYTES = 64 * KIB
MAX_CSV_FIELD_BYTES = 128 * KIB
MAX_CSV_RECORD_BYTES = MIB
MAX_CSV_COLUMNS = 256
MAX_JSON_OBJECT_BYTES = MIB
MAX_JSON_DEPTH = 32
JSON_READ_CHUNK_BYTES = 64 * KIB


class ParserSecurityError(ValueError):
    """Safe validation error for malformed or excessive input."""


def _positive_limit(value: int) -> int:
    if type(value) is not int or value < 1:
        raise ValueError("Invalid parser limit.")

    return value


def validate_text(
    value: str,
    *,
    max_bytes: int,
) -> str:
    """Validate UTF-8 byte size and reject null characters."""

    _positive_limit(max_bytes)

    if not isinstance(value, str):
        raise ParserSecurityError("Invalid text content.")

    if len(value) > max_bytes:
        raise ParserSecurityError("Text exceeds the permitted size.")

    if "\x00" in value:
        raise ParserSecurityError("Null characters are not permitted.")

    try:
        size = len(value.encode("utf-8", errors="strict"))
    except UnicodeError:
        raise ParserSecurityError("Invalid UTF-8 content.") from None

    if size > max_bytes:
        raise ParserSecurityError("Text exceeds the permitted size.")

    return value


def decode_utf8(
    value: bytes,
    *,
    max_bytes: int,
    allow_bom: bool = False,
) -> str:
    """Decode bounded bytes without exposing input in errors."""

    _positive_limit(max_bytes)

    if not isinstance(value, bytes):
        raise ParserSecurityError("Invalid binary content.")

    if len(value) > max_bytes:
        raise ParserSecurityError("Record exceeds the permitted size.")

    try:
        text = value.decode(
            "utf-8-sig" if allow_bom else "utf-8",
            errors="strict",
        )
    except UnicodeError:
        raise ParserSecurityError("Invalid UTF-8 content.") from None

    return validate_text(text, max_bytes=max_bytes)


def iter_bounded_lines(
    stream: BinaryIO,
    *,
    max_bytes: int = MAX_LOG_RECORD_BYTES,
) -> Iterator[str]:
    """Read physical lines with a hard byte bound.

    The limit includes the line terminator and any initial BOM.
    LF and CRLF line endings are supported.
    """

    _positive_limit(max_bytes)

    first = True

    while True:
        raw = stream.readline(max_bytes + 1)

        if not raw:
            return

        if len(raw) > max_bytes:
            raise ParserSecurityError(
                "Log record exceeds the permitted size."
            )

        yield decode_utf8(
            raw,
            max_bytes=max_bytes,
            allow_bom=first,
        )

        first = False


def iter_text_records(
    path: str | Path,
    *,
    max_bytes: int = MAX_LOG_RECORD_BYTES,
) -> Iterator[str]:
    """Read bounded UTF-8 text records from a file."""

    try:
        with Path(path).open("rb") as stream:
            yield from iter_bounded_lines(
                stream,
                max_bytes=max_bytes,
            )
    except OSError:
        raise ParserSecurityError(
            "Unable to read the input file."
        ) from None


class _BoundedCsvInput:
    """Track physical input consumed for each logical CSV row."""

    def __init__(self, stream, max_record_bytes):
        self.stream = stream
        self.maximum = _positive_limit(max_record_bytes)
        self.used = 0
        self.first = True

    def __iter__(self):
        return self

    def reset_record(self):
        self.used = 0

    def __next__(self):
        remaining = self.maximum - self.used

        raw = self.stream.readline(remaining + 1)

        if not raw:
            raise StopIteration

        if len(raw) > remaining:
            raise ParserSecurityError(
                "CSV record exceeds the permitted size."
            )

        self.used += len(raw)

        text = decode_utf8(
            raw,
            max_bytes=self.maximum,
            allow_bom=self.first,
        )

        self.first = False

        return text


def validate_csv_row(
    row: list[str],
    *,
    max_columns: int = MAX_CSV_COLUMNS,
    max_field_bytes: int = MAX_CSV_FIELD_BYTES,
) -> list[str]:
    """Validate parsed CSV fields and column count."""

    _positive_limit(max_columns)
    _positive_limit(max_field_bytes)

    if not isinstance(row, list):
        raise ParserSecurityError("Invalid CSV record.")

    if len(row) > max_columns:
        raise ParserSecurityError(
            "CSV record contains too many columns."
        )

    for field in row:
        validate_text(
            field,
            max_bytes=max_field_bytes,
        )

    return row


def iter_csv_rows(
    stream: BinaryIO,
    *,
    max_record_bytes: int = MAX_CSV_RECORD_BYTES,
    max_field_bytes: int = MAX_CSV_FIELD_BYTES,
    max_columns: int = MAX_CSV_COLUMNS,
) -> Iterator[list[str]]:
    """Read bounded CSV records, including quoted multiline fields."""

    _positive_limit(max_record_bytes)
    _positive_limit(max_field_bytes)
    _positive_limit(max_columns)

    source = _BoundedCsvInput(
        stream,
        max_record_bytes,
    )

    reader = csv.reader(source, strict=True)

    while True:
        source.reset_record()

        try:
            row = next(reader)
        except StopIteration:
            return
        except csv.Error:
            raise ParserSecurityError(
                "Malformed or oversized CSV record."
            ) from None

        yield validate_csv_row(
            row,
            max_columns=max_columns,
            max_field_bytes=max_field_bytes,
        )


def iter_csv_records(
    path: str | Path,
    *,
    max_record_bytes: int = MAX_CSV_RECORD_BYTES,
    max_field_bytes: int = MAX_CSV_FIELD_BYTES,
    max_columns: int = MAX_CSV_COLUMNS,
) -> Iterator[dict[str, str]]:
    """Read validated CSV dictionaries with an explicit header."""

    try:
        with Path(path).open("rb") as stream:

            rows = iter_csv_rows(
                stream,
                max_record_bytes=max_record_bytes,
                max_field_bytes=max_field_bytes,
                max_columns=max_columns,
            )

            header = next(rows, None)

            if not header:
                raise ParserSecurityError(
                    "CSV file is missing its header."
                )

            normalized = [
                name.strip().casefold()
                for name in header
            ]

            if (
                any(not name for name in normalized)
                or len(set(normalized)) != len(normalized)
            ):
                raise ParserSecurityError(
                    "CSV header contains invalid or duplicate columns."
                )

            for row in rows:

                if not row:
                    continue

                if len(row) != len(header):
                    raise ParserSecurityError(
                        "CSV record does not match its header."
                    )

                yield dict(zip(header, row))

    except OSError:
        raise ParserSecurityError(
            "Unable to read the input file."
        ) from None


def validate_json_depth(
    text: str,
    *,
    max_depth: int = MAX_JSON_DEPTH,
) -> None:
    """Check JSON nesting before invoking the JSON decoder.

    Brackets inside quoted strings are ignored.
    Full grammar validation remains the decoder's responsibility.
    """

    _positive_limit(max_depth)

    stack = []
    in_string = False
    escaped = False

    for char in text:

        if in_string:

            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                in_string = False

            continue

        if char == '"':
            in_string = True

        elif char in "{[":
            stack.append(char)

            if len(stack) > max_depth:
                raise ParserSecurityError(
                    "JSON nesting exceeds the permitted depth."
                )

        elif char in "}]":
            expected = "{" if char == "}" else "["

            if not stack or stack[-1] != expected:
                raise ParserSecurityError(
                    "Malformed JSON record."
                )

            stack.pop()

    if stack or in_string or escaped:
        raise ParserSecurityError(
            "Incomplete JSON record."
        )


def _unique_json_object(pairs):
    result = {}

    for key, value in pairs:

        if key in result:
            raise ParserSecurityError(
                "Duplicate JSON keys are not permitted."
            )

        result[key] = value

    return result


def _reject_json_constant(value):
    raise ParserSecurityError(
        "Non-finite JSON numbers are not permitted."
    )


def _finite_json_float(value):
    number = float(value)

    if not math.isfinite(number):
        raise ParserSecurityError(
            "Non-finite JSON numbers are not permitted."
        )

    return number


def _validate_decoded_strings(value, max_bytes):
    pending = [value]

    while pending:
        current = pending.pop()

        if isinstance(current, str):
            validate_text(
                current,
                max_bytes=max_bytes,
            )

        elif isinstance(current, dict):
            pending.extend(current.keys())
            pending.extend(current.values())

        elif isinstance(current, list):
            pending.extend(current)


def decode_json_object(
    text: str,
    *,
    max_bytes: int = MAX_JSON_OBJECT_BYTES,
    max_depth: int = MAX_JSON_DEPTH,
) -> dict:
    """Decode exactly one bounded, strictly validated JSON object."""

    validate_text(
        text,
        max_bytes=max_bytes,
    )

    validate_json_depth(
        text,
        max_depth=max_depth,
    )

    try:
        result = json.loads(
            text,
            object_pairs_hook=_unique_json_object,
            parse_constant=_reject_json_constant,
            parse_float=_finite_json_float,
        )

    except ParserSecurityError:
        raise

    except (ValueError, OverflowError, RecursionError):
        raise ParserSecurityError(
            "Malformed JSON record."
        ) from None

    if not isinstance(result, dict):
        raise ParserSecurityError(
            "JSON record must be an object."
        )

    _validate_decoded_strings(
        result,
        max_bytes,
    )

    return result