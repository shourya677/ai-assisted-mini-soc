"""Bounded CSV batches for uploaded ML authentication datasets."""

import csv
import io
from contextlib import contextmanager
from pathlib import Path

import pandas as pd

from backend.security.parser_limits import (
    ParserSecurityError,
    iter_csv_rows,
)


MAX_ML_BATCH_BYTES = 8 * 1024 * 1024
MAX_ML_BATCH_ROWS = 50_000


def _positive_integer(value):
    if type(value) is not int or value < 1:
        raise ValueError("Invalid ML CSV batch limit.")

    return value


def _encode_row(row):
    output = io.StringIO(newline="")

    writer = csv.writer(
        output,
        lineterminator="\r\n",
    )

    writer.writerow(row)

    return output.getvalue().encode("utf-8")


def _to_dataframe(header_bytes, rows, row_offset):
    """Retain pandas CSV inference and missing-value behavior."""

    data = header_bytes + b"".join(rows)

    try:
        frame = pd.read_csv(
            io.BytesIO(data),
            compression=None,
        )

        frame.index = pd.RangeIndex(
            start=row_offset,
            stop=row_offset + len(frame),
        )

        return frame

    except (
        pd.errors.ParserError,
        pd.errors.EmptyDataError,
        UnicodeError,
        ValueError,
        OverflowError,
    ):
        raise ParserSecurityError(
            "Invalid authentication CSV data."
        ) from None


def iter_ml_csv_chunks(
    path,
    *,
    chunk_size=MAX_ML_BATCH_ROWS,
    max_batch_bytes=MAX_ML_BATCH_BYTES,
):
    """Yield validated DataFrames with row and byte budgets."""

    chunk_size = min(
        _positive_integer(chunk_size),
        MAX_ML_BATCH_ROWS,
    )

    max_batch_bytes = min(
        _positive_integer(max_batch_bytes),
        MAX_ML_BATCH_BYTES,
    )

    try:
        with Path(path).open("rb") as stream:

            rows = iter_csv_rows(stream)

            header = next(rows, None)

            if not header:
                raise ParserSecurityError(
                    "CSV file contains no readable data"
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

            header_bytes = _encode_row(header)

            if len(header_bytes) >= max_batch_bytes:
                raise ParserSecurityError(
                    "CSV header exceeds the batch size limit."
                )

            pending = []
            used = len(header_bytes)
            row_offset = 0

            for row in rows:

                if not row:
                    continue

                if len(row) != len(header):
                    raise ParserSecurityError(
                        "CSV record does not match its header."
                    )

                encoded = _encode_row(row)

                if (
                    len(header_bytes) + len(encoded)
                    > max_batch_bytes
                ):
                    raise ParserSecurityError(
                        "CSV record exceeds the batch size limit."
                    )

                if pending and (
                    len(pending) >= chunk_size
                    or used + len(encoded) > max_batch_bytes
                ):
                    frame = _to_dataframe(
                        header_bytes,
                        pending,
                        row_offset,
                    )

                    row_offset += len(frame)

                    yield frame

                    pending = []
                    used = len(header_bytes)

                pending.append(encoded)
                used += len(encoded)

            if pending:
                yield _to_dataframe(
                    header_bytes,
                    pending,
                    row_offset,
                )

    except OSError:
        raise ParserSecurityError(
            "Unable to read the input file."
        ) from None


@contextmanager
def open_ml_csv_chunks(path, *, chunk_size):
    """Close the underlying iterator on success or failure."""

    iterator = iter_ml_csv_chunks(
        path,
        chunk_size=chunk_size,
    )

    try:
        yield iterator
    finally:
        iterator.close()
