import io
import json

import pandas as pd
import pytest

from backend.log_ingestion import streaming_parser

from backend.security import bounded_ml_csv as ml_csv

from backend.security.parser_limits import (
    ParserSecurityError,
)


Error = ParserSecurityError

VALID_LOG = (
    "2026-08-19 18:00:01 "
    "LOGIN_FAILED user=admin ip=192.168.1.10"
)

CSV_HEADER = (
    "timestamp,event_type,username,source_ip\n"
)

CSV_RECORD = (
    "2026-08-19 18:00:01,"
    "LOGIN_FAILED,admin,192.168.1.10\n"
)

ML_HEADER = (
    "time,source_user,destination_user,"
    "source_computer,destination_computer,"
    "authentication_type,logon_type,"
    "orientation,success\n"
)

ML_RECORDS = [
    "1,U1,U2,C1,C2,Kerberos,Network,LogOn,Fail\n",
    "2,U1,U2,C1,C2,Kerberos,Network,LogOn,Success\n",
    "3,U3,U4,C3,C4,NTLM,Network,LogOn,Fail\n",
]


def write_file(tmp_path, filename, content):
    path = tmp_path / filename

    if isinstance(content, bytes):
        path.write_bytes(content)
    else:
        path.write_text(
            content,
            encoding="utf-8",
            newline="",
        )

    return path


@pytest.mark.parametrize("extension", [".log", ".txt"])
def test_valid_text_events(tmp_path, extension):
    path = write_file(
        tmp_path,
        "events" + extension,
        VALID_LOG + "\n" + VALID_LOG + "\n",
    )

    events = list(
        streaming_parser.iter_log_events(path)
    )

    assert len(events) == 2
    assert events[0].event_type == "LOGIN_FAILED"
    assert events[0].username == "admin"
    assert events[0].source_ip == "192.168.1.10"


def test_invalid_text_line_does_not_disclose_content(
    tmp_path,
    capsys,
    caplog,
):
    path = write_file(
        tmp_path,
        "events.log",
        "private-marker invalid\n" + VALID_LOG + "\n",
    )

    events = list(
        streaming_parser.iter_log_events(path)
    )

    assert len(events) == 1

    captured = capsys.readouterr()

    assert "private-marker" not in captured.out
    assert "private-marker" not in captured.err
    assert "private-marker" not in caplog.text


@pytest.mark.parametrize(
    "content",
    [
        pytest.param(b"x" * 65537, id="oversized-text"),
        b"\xff\n",
        b"private\x00marker\n",
    ],
)
def test_unsafe_text_rejected(tmp_path, content):
    path = write_file(
        tmp_path,
        "events.log",
        content,
    )

    with pytest.raises(Error):
        list(streaming_parser.iter_log_events(path))


def test_utf8_bom_text(tmp_path):
    path = write_file(
        tmp_path,
        "events.txt",
        b"\xef\xbb\xbf" + VALID_LOG.encode(),
    )

    events = list(
        streaming_parser.iter_log_events(path)
    )

    assert len(events) == 1


def test_embedded_json_text(tmp_path):
    record = {
        "timestamp": "2026-08-19 18:00:01",
        "event_type": "LOGIN_FAILED",
        "username": "admin",
        "source_ip": "192.168.1.10",
    }

    path = write_file(
        tmp_path,
        "events.log",
        json.dumps(record) + "\n",
    )

    events = list(
        streaming_parser.iter_log_events(path)
    )

    assert len(events) == 1
    assert events[0].username == "admin"


def test_embedded_json_duplicate_keys_rejected(tmp_path):
    path = write_file(
        tmp_path,
        "events.log",
        '{"a":1,"a":2}\n',
    )

    with pytest.raises(Error):
        list(streaming_parser.iter_log_events(path))


def test_valid_csv_events(tmp_path):
    path = write_file(
        tmp_path,
        "events.csv",
        CSV_HEADER + CSV_RECORD * 3,
    )

    events = list(
        streaming_parser.iter_log_events(path)
    )

    assert len(events) == 3
    assert events[0].username == "admin"


@pytest.mark.parametrize(
    "content",
    [
        "",
        "a,a\n1,2\n",
        "a,A\n1,2\n",
        "a,b\n1\n",
        "a,b\n1,2,3\n",
        'a,b\n"unterminated\n',
        pytest.param("a,b\n" + "x" * 131073 + ",y\n", id="oversized-csv-field"),
        ",".join(["a"] * 257) + "\n",
    ],
)
def test_unsafe_csv_rejected(tmp_path, content):
    path = write_file(
        tmp_path,
        "events.csv",
        content,
    )

    with pytest.raises(Error):
        list(streaming_parser.iter_log_events(path))


def test_csv_event_error_sanitized(tmp_path):
    path = write_file(
        tmp_path,
        "events.csv",
        CSV_HEADER
        + "private-marker,LOGIN_FAILED,admin,192.0.2.10\n",
    )

    with pytest.raises(Error) as error:
        list(streaming_parser.iter_log_events(path))

    assert "private-marker" not in str(error.value)


def test_ml_pandas_compatibility(tmp_path):
    content = ML_HEADER + "".join(ML_RECORDS)

    path = write_file(
        tmp_path,
        "dataset.csv",
        content,
    )

    actual = list(
        ml_csv.iter_ml_csv_chunks(
            path,
            chunk_size=2,
        )
    )

    expected = list(
        pd.read_csv(
            io.StringIO(content),
            chunksize=2,
        )
    )

    assert len(actual) == len(expected)

    for left, right in zip(actual, expected):
        pd.testing.assert_frame_equal(left, right)


@pytest.mark.parametrize("chunk_size", [1, 2, 3, 100])
def test_ml_no_record_loss(tmp_path, chunk_size):
    path = write_file(
        tmp_path,
        "dataset.csv",
        ML_HEADER + "".join(ML_RECORDS),
    )

    chunks = list(
        ml_csv.iter_ml_csv_chunks(
            path,
            chunk_size=chunk_size,
        )
    )

    assert sum(map(len, chunks)) == 3

    combined = pd.concat(
        chunks,
        ignore_index=True,
    )

    assert combined["time"].tolist() == [1, 2, 3]


def test_ml_byte_budget(tmp_path):
    path = write_file(
        tmp_path,
        "dataset.csv",
        "a,b\n" + "1234567890,x\n" * 20,
    )

    chunks = list(
        ml_csv.iter_ml_csv_chunks(
            path,
            chunk_size=100,
            max_batch_bytes=40,
        )
    )

    assert len(chunks) > 1
    assert sum(map(len, chunks)) == 20
    assert all(len(chunk) <= 2 for chunk in chunks)


def test_ml_oversized_single_batch_record(tmp_path):
    path = write_file(
        tmp_path,
        "dataset.csv",
        "a,b\n" + "x" * 100 + ",y\n",
    )

    with pytest.raises(Error):
        list(
            ml_csv.iter_ml_csv_chunks(
                path,
                max_batch_bytes=32,
            )
        )


@pytest.mark.parametrize(
    "content",
    [
        b"",
        b"a,a\n1,2\n",
        b"a,A\n1,2\n",
        b"a,b\n1\n",
        b"a,b\n1,2,3\n",
        b'a,b\n"unterminated\n',
        b"a,b\n\xff,1\n",
        b"a,b\n\x00,1\n",
        pytest.param(b"a,b\n" + b"x" * 131073 + b",1\n", id="oversized-ml-csv-field"),
    ],
)
def test_ml_invalid_csv(tmp_path, content):
    path = write_file(
        tmp_path,
        "dataset.csv",
        content,
    )

    with pytest.raises(Error):
        list(ml_csv.iter_ml_csv_chunks(path))


def test_ml_quoted_multiline_field(tmp_path):
    path = write_file(
        tmp_path,
        "dataset.csv",
        'a,b\n"first\nsecond",x\n',
    )

    chunks = list(
        ml_csv.iter_ml_csv_chunks(path)
    )

    assert chunks[0].iloc[0]["a"] == "first\nsecond"


def test_ml_missing_value_compatibility(tmp_path):
    content = (
        "a,b,c\n"
        "1,,NA\n"
        "2,Fail,Success\n"
    )

    path = write_file(
        tmp_path,
        "dataset.csv",
        content,
    )

    actual = next(
        ml_csv.iter_ml_csv_chunks(path)
    )

    expected = pd.read_csv(
        io.StringIO(content)
    )

    pd.testing.assert_frame_equal(actual, expected)


def test_ml_header_only(tmp_path):
    path = write_file(
        tmp_path,
        "dataset.csv",
        ML_HEADER,
    )

    assert list(
        ml_csv.iter_ml_csv_chunks(path)
    ) == []


@pytest.mark.parametrize(
    "kwargs",
    [
        {"chunk_size": 0},
        {"chunk_size": True},
        {"chunk_size": -1},
        {"max_batch_bytes": 0},
        {"max_batch_bytes": None},
    ],
)
def test_ml_invalid_limits(tmp_path, kwargs):
    path = write_file(
        tmp_path,
        "dataset.csv",
        "a,b\n1,2\n",
    )

    with pytest.raises(ValueError):
        list(
            ml_csv.iter_ml_csv_chunks(
                path,
                **kwargs,
            )
        )


def test_ml_context_closes_iterator(tmp_path):
    path = write_file(
        tmp_path,
        "dataset.csv",
        ML_HEADER + "".join(ML_RECORDS),
    )

    with ml_csv.open_ml_csv_chunks(
        path,
        chunk_size=1,
    ) as chunks:
        assert len(next(chunks)) == 1

    with pytest.raises(StopIteration):
        next(chunks)

    path.unlink()

    assert not path.exists()


def test_ml_context_closes_on_failure(tmp_path):
    path = write_file(
        tmp_path,
        "dataset.csv",
        ML_HEADER + "".join(ML_RECORDS),
    )

    with pytest.raises(RuntimeError):
        with ml_csv.open_ml_csv_chunks(
            path,
            chunk_size=1,
        ) as chunks:
            next(chunks)
            raise RuntimeError("synthetic failure")

    path.unlink()

    assert not path.exists()


def test_ml_pipeline_uses_bounded_reader():
    from backend.ml import streaming_detection_pipeline

    assert (
        streaming_detection_pipeline.open_ml_csv_chunks
        is ml_csv.open_ml_csv_chunks
    )
