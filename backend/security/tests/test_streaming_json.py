import io
import json

import pytest

from backend.security.parser_limits import ParserSecurityError
from backend.security.streaming_json import (
    iter_json_objects,
    iter_json_records,
)


Error = ParserSecurityError


def parse(data, **kwargs):
    return list(
        iter_json_objects(
            io.BytesIO(data),
            **kwargs,
        )
    )


@pytest.mark.parametrize("chunk_size", [1, 2, 3, 7, 64, 65536])
@pytest.mark.parametrize(
    "data,expected",
    [
        (b"{}", [{}]),
        (b'{"a":1}', [{"a": 1}]),
        (b' \r\n {"a":1} \t\n', [{"a": 1}]),
        (b'{\n"a":1\n}', [{"a": 1}]),
        (b"[]", []),
        (b"[ \n ]", []),
        (b"[{},{}]", [{}, {}]),
        (b'[{"a":1},{"a":2}]', [{"a": 1}, {"a": 2}]),
        (b'[\n{"a":1},\n{"a":2}\n]', [{"a": 1}, {"a": 2}]),
        (b'{"a":1}\n{"a":2}', [{"a": 1}, {"a": 2}]),
        (b'{"a":1}\r\n\r\n{"a":2}\n', [{"a": 1}, {"a": 2}]),
        (b"\xef\xbb\xbf{}", [{}]),
        (b"\xef\xbb\xbf[{},{}]", [{}, {}]),
        (
            '{"text":"\u00e9\U0001f642"}'.encode("utf-8"),
            [{"text": "\u00e9\U0001f642"}],
        ),
        (
            json.dumps({"text": 'quoted " } [ \\' }).encode(),
            [{"text": 'quoted " } [ \\'}],
        ),
        (
            b'{"a":[{"b":[1,2,3]}]}',
            [{"a": [{"b": [1, 2, 3]}]}],
        ),
    ],
)
def test_supported_formats(data, expected, chunk_size):
    assert parse(
        data,
        chunk_size=chunk_size,
    ) == expected


@pytest.mark.parametrize("chunk_size", [1, 7, 65536])
@pytest.mark.parametrize(
    "data",
    [
        b"",
        b" \r\n ",
        b"null",
        b"true",
        b"123",
        b'"text"',
        b"{",
        b"[",
        b"[{}",
        b"[{},",
        b"[{},]",
        b"[,{}]",
        b"[{},,{}]",
        b"[{} {}]",
        b"[1]",
        b"[null]",
        b"[[]]",
        b"[{}]{}",
        b"[{}] trailing",
        b"{}{}",
        b"{} {}",
        b"{}\n[]",
        b"{}\nnull",
        b"{}\n{}\ninvalid",
        b"{}\n{\n\"a\":1\n}",
        b'{\n"a":1\n}\n{}',
        b'{"a":1,}',
        b'{"a":}',
        b'{"a":1,"a":2}',
        b'{"a":NaN}',
        b'{"a":Infinity}',
        b'{"a":1e9999}',
        b'{"a":"\\u0000"}',
        b'{"a":"\\ud800"}',
        b'{"a":[1,2}',
        b'{"a":"unterminated}',
        b'{"a":"\xff"}',
        b"{}\n\xff",
        b"{}\n\xe2\x82",
        b"{}\x00",
        b"\xef\xbb\xbf",
    ],
)
def test_invalid_documents(data, chunk_size):
    with pytest.raises(Error):
        parse(data, chunk_size=chunk_size)


@pytest.mark.parametrize("count", [2, 100, 5000])
def test_json_lines_no_record_loss(count):
    expected = [
        {"sequence": index}
        for index in range(count)
    ]

    data = "\n".join(
        json.dumps(record)
        for record in expected
    ).encode("utf-8")

    assert parse(data) == expected


@pytest.mark.parametrize("chunk_size", [1, 17, 65536])
def test_array_no_record_loss(chunk_size):
    expected = [
        {"sequence": index}
        for index in range(1000)
    ]

    assert parse(
        json.dumps(expected).encode(),
        chunk_size=chunk_size,
    ) == expected


def test_large_object_spanning_chunks():
    expected = {
        "message": "x" * 150000
    }

    assert parse(
        json.dumps(expected).encode()
    ) == [expected]


def test_object_exact_byte_boundary():
    data = '{"a":"\u00e9"}'.encode("utf-8")

    assert parse(
        data,
        max_bytes=len(data),
        chunk_size=1,
    ) == [{"a": "\u00e9"}]

    with pytest.raises(Error, match="size"):
        parse(
            data,
            max_bytes=len(data) - 1,
            chunk_size=1,
        )


def test_per_object_limit_not_document_limit():
    data = b"[{}, {}, {}, {}]"

    assert parse(
        data,
        max_bytes=2,
    ) == [{}, {}, {}, {}]


def test_depth_boundary():
    data = b'{"a":[{"b":1}]}'

    assert parse(
        data,
        max_depth=3,
    ) == [{"a": [{"b": 1}]}]

    with pytest.raises(Error, match="nesting"):
        parse(data, max_depth=2)


def test_excessive_depth_rejected():
    data = (
        b'{"a":'
        + b"[" * 100
        + b"0"
        + b"]" * 100
        + b"}"
    )

    with pytest.raises(Error, match="nesting"):
        parse(data)


def test_large_whitespace_prefix():
    data = b" " * 200000 + b"{}"

    assert parse(
        data,
        max_bytes=2,
        chunk_size=1024,
    ) == [{}]


def test_trailing_content_after_multiple_chunks():
    data = b"[{}]" + b" " * 200000 + b"invalid"

    with pytest.raises(Error, match="Unexpected content"):
        parse(data)


def test_bounded_binary_reads():
    class TrackedStream(io.BytesIO):

        def __init__(self, data):
            super().__init__(data)
            self.requests = []

        def read(self, size=-1):
            self.requests.append(size)

            assert 0 < size <= 16

            return super().read(size)

    stream = TrackedStream(
        b'{"a":"' + b"x" * 100000 + b'"}'
    )

    with pytest.raises(Error, match="size"):
        list(
            iter_json_objects(
                stream,
                max_bytes=64,
                chunk_size=16,
            )
        )

    assert stream.tell() <= 80
    assert stream.requests


def test_array_is_incremental():
    stream = io.BytesIO(
        b"[{}," + b"{}," * 10000 + b"{}]"
    )

    records = iter_json_objects(
        stream,
        chunk_size=16,
    )

    try:
        assert next(records) == {}
        assert stream.tell() <= 16
    finally:
        records.close()


@pytest.mark.parametrize(
    "kwargs",
    [
        {"max_bytes": 0},
        {"max_bytes": True},
        {"max_depth": 0},
        {"max_depth": -1},
        {"chunk_size": 0},
        {"chunk_size": None},
        {"chunk_size": 1.5},
    ],
)
def test_invalid_limits(kwargs):
    with pytest.raises(ValueError):
        parse(b"{}", **kwargs)


def test_file_reader(tmp_path):
    path = tmp_path / "events.json"

    path.write_bytes(
        b'{"a":1}\n{"a":2}\n'
    )

    assert list(
        iter_json_records(path)
    ) == [{"a": 1}, {"a": 2}]


def test_missing_file_sanitized(tmp_path):
    path = tmp_path / "private-file.json"

    with pytest.raises(Error) as error:
        list(iter_json_records(path))

    assert str(error.value) == "Unable to read the input file."


def test_invalid_record_does_not_disclose_content():
    with pytest.raises(Error) as error:
        parse(b'{"private-marker":invalid}')

    assert "private-marker" not in str(error.value)


def test_existing_parser_integration(tmp_path, monkeypatch):
    from backend.log_ingestion import streaming_parser

    monkeypatch.setattr(
        streaming_parser,
        "_event_from_record",
        lambda record: record,
    )

    path = tmp_path / "events.json"

    expected = [
        {"sequence": index}
        for index in range(5000)
    ]

    path.write_text(
        "\n".join(
            json.dumps(record)
            for record in expected
        ),
        encoding="utf-8",
    )

    assert list(
        streaming_parser.iter_log_events(path)
    ) == expected


def test_event_validation_error_sanitized(tmp_path, monkeypatch):
    from backend.log_ingestion import streaming_parser

    def reject(record):
        raise ValueError("private-record-content")

    monkeypatch.setattr(
        streaming_parser,
        "_event_from_record",
        reject,
    )

    path = tmp_path / "events.json"
    path.write_bytes(b"{}")

    with pytest.raises(Error) as error:
        list(
            streaming_parser.iter_log_events(path)
        )

    assert "private-record-content" not in str(error.value)


def test_existing_parser_rejects_trailing_content(
    tmp_path,
    monkeypatch,
):
    from backend.log_ingestion import streaming_parser

    monkeypatch.setattr(
        streaming_parser,
        "_event_from_record",
        lambda record: record,
    )

    path = tmp_path / "events.json"

    path.write_bytes(
        b"[{}]" + b" " * 100000 + b"invalid"
    )

    with pytest.raises(Error):
        list(
            streaming_parser.iter_log_events(path)
        )
