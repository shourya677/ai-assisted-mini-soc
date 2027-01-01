import csv
import io
import json

import pytest

from backend.security import parser_limits as limits


Error = limits.ParserSecurityError


def test_default_limits():
    assert limits.MAX_LOG_RECORD_BYTES == 65536
    assert limits.MAX_CSV_FIELD_BYTES == 131072
    assert limits.MAX_CSV_RECORD_BYTES == 1048576
    assert limits.MAX_CSV_COLUMNS == 256
    assert limits.MAX_JSON_OBJECT_BYTES == 1048576
    assert limits.MAX_JSON_DEPTH == 32
    assert limits.JSON_READ_CHUNK_BYTES == 65536


@pytest.mark.parametrize(
    "value",
    [0, -1, True, False, None, 1.5, "8"],
)
def test_invalid_limits(value):
    with pytest.raises(ValueError):
        limits.validate_text("a", max_bytes=value)


@pytest.mark.parametrize(
    "value,size",
    [
        ("", 1),
        ("a", 1),
        ("abcd", 4),
        ("é", 2),
        ("🙂", 4),
    ],
)
def test_valid_text(value, size):
    assert limits.validate_text(
        value,
        max_bytes=size,
    ) == value


@pytest.mark.parametrize(
    "value,size",
    [
        ("abcde", 4),
        ("é", 1),
        ("🙂", 3),
        ("a\x00b", 10),
        ("\ud800", 10),
        (None, 10),
        (b"abc", 10),
    ],
)
def test_invalid_text(value, size):
    with pytest.raises(Error):
        limits.validate_text(
            value,
            max_bytes=size,
        )


@pytest.mark.parametrize(
    "value,allow_bom,expected",
    [
        (b"abc", False, "abc"),
        (b"\xef\xbb\xbfabc", True, "abc"),
        (b"\xef\xbb\xbfabc", False, "\ufeffabc"),
        ("é".encode(), False, "é"),
        (b"", False, ""),
    ],
)
def test_utf8_decoding(value, allow_bom, expected):
    assert limits.decode_utf8(
        value,
        max_bytes=16,
        allow_bom=allow_bom,
    ) == expected


@pytest.mark.parametrize(
    "value",
    [
        b"\xff",
        b"\xc0\x80",
        b"\xe2\x82",
        b"a\x00b",
        b"a" * 17,
        "text",
        None,
    ],
)
def test_invalid_utf8(value):
    with pytest.raises(Error):
        limits.decode_utf8(
            value,
            max_bytes=16,
        )


@pytest.mark.parametrize(
    "data,expected",
    [
        (b"", []),
        (b"a\nb\n", ["a\n", "b\n"]),
        (b"a\r\nb\r\n", ["a\r\n", "b\r\n"]),
        (b"last", ["last"]),
        (b"\n\n", ["\n", "\n"]),
        (b"\xef\xbb\xbfa\nb", ["a\n", "b"]),
    ],
)
def test_bounded_lines(data, expected):
    assert list(
        limits.iter_bounded_lines(
            io.BytesIO(data),
            max_bytes=8,
        )
    ) == expected


@pytest.mark.parametrize(
    "data",
    [
        b"123456789",
        b"12345678\n",
        b"a\n123456789\n",
        b"a\x00b\n",
        b"\xff\n",
    ],
)
def test_rejected_lines(data):
    with pytest.raises(Error):
        list(
            limits.iter_bounded_lines(
                io.BytesIO(data),
                max_bytes=8,
            )
        )


def test_exact_line_boundary():
    result = list(
        limits.iter_bounded_lines(
            io.BytesIO(b"1234567\n"),
            max_bytes=8,
        )
    )

    assert result == ["1234567\n"]


def test_bounded_read_size():
    class TrackedStream(io.BytesIO):

        def __init__(self, data):
            super().__init__(data)
            self.sizes = []

        def readline(self, size=-1):
            self.sizes.append(size)
            return super().readline(size)

    stream = TrackedStream(b"x" * 10000)

    with pytest.raises(Error):
        list(
            limits.iter_bounded_lines(
                stream,
                max_bytes=8,
            )
        )

    assert stream.sizes == [9]
    assert stream.tell() == 9


def test_text_file(tmp_path):
    path = tmp_path / "events.log"
    path.write_bytes(b"a\nb\n")

    assert list(
        limits.iter_text_records(path)
    ) == ["a\n", "b\n"]


def test_missing_text_file_is_sanitized(tmp_path):
    path = tmp_path / "private-name.log"

    with pytest.raises(Error) as error:
        list(limits.iter_text_records(path))

    assert str(error.value) == "Unable to read the input file."
    assert "private-name" not in str(error.value)


@pytest.mark.parametrize(
    "data,expected",
    [
        (b"a,b\n1,2\n", [["a", "b"], ["1", "2"]]),
        (b"a,b\r\n1,2\r\n", [["a", "b"], ["1", "2"]]),
        (b'a,b\n"x,y",z\n', [["a", "b"], ["x,y", "z"]]),
        (b'"a\nb",c\n', [["a\nb", "c"]]),
        (b'"a""b",c\n', [['a"b', "c"]]),
        (b"\xef\xbb\xbfa,b\n", [["a", "b"]]),
        (b"", []),
        (b"\n", [[]]),
    ],
)
def test_valid_csv_rows(data, expected):
    assert list(
        limits.iter_csv_rows(
            io.BytesIO(data),
            max_record_bytes=64,
            max_field_bytes=32,
            max_columns=4,
        )
    ) == expected


@pytest.mark.parametrize(
    "data,record_limit,field_limit,column_limit",
    [
        (b"abcdef\n", 4, 8, 4),
        (b"abcdef\n", 16, 4, 4),
        (b"a,b,c,d,e\n", 32, 8, 4),
        (b'"a\nb\nc\n', 32, 16, 4),
        (b'"1234\n5678"\n', 8, 16, 4),
        (b"a,\xff\n", 32, 16, 4),
        (b"a,\x00\n", 32, 16, 4),
        ("ééé\n".encode(), 32, 4, 4),
    ],
)
def test_invalid_csv_rows(
    data,
    record_limit,
    field_limit,
    column_limit,
):
    with pytest.raises(Error):
        list(
            limits.iter_csv_rows(
                io.BytesIO(data),
                max_record_bytes=record_limit,
                max_field_bytes=field_limit,
                max_columns=column_limit,
            )
        )


def test_csv_exact_boundaries():
    assert list(
        limits.iter_csv_rows(
            io.BytesIO(b"abcd\n"),
            max_record_bytes=5,
            max_field_bytes=4,
            max_columns=1,
        )
    ) == [["abcd"]]


def test_csv_multiline_exact_boundary():
    assert list(
        limits.iter_csv_rows(
            io.BytesIO(b'"a\nb"\n'),
            max_record_bytes=6,
            max_field_bytes=3,
            max_columns=1,
        )
    ) == [["a\nb"]]


def test_csv_record_budget_resets():
    assert list(
        limits.iter_csv_rows(
            io.BytesIO(b"abcd\nabcd\nabcd\n"),
            max_record_bytes=5,
            max_field_bytes=4,
        )
    ) == [["abcd"], ["abcd"], ["abcd"]]


def test_csv_global_limit_unchanged():
    before = csv.field_size_limit()

    list(
        limits.iter_csv_rows(
            io.BytesIO(b"a,b\n"),
            max_field_bytes=4,
        )
    )

    assert csv.field_size_limit() == before


def test_csv_dictionary_records(tmp_path):
    path = tmp_path / "events.csv"

    path.write_bytes(
        b"user,source_ip\n"
        b"admin,192.0.2.10\n"
        b"\n"
        b"analyst,192.0.2.20\n"
    )

    assert list(
        limits.iter_csv_records(path)
    ) == [
        {"user": "admin", "source_ip": "192.0.2.10"},
        {"user": "analyst", "source_ip": "192.0.2.20"},
    ]


@pytest.mark.parametrize(
    "data",
    [
        b"",
        b"\n",
        b"a,a\n1,2\n",
        b"a,A\n1,2\n",
        b"a, a \n1,2\n",
        b"a,\n1,2\n",
        b"a,b\n1\n",
        b"a,b\n1,2,3\n",
    ],
)
def test_invalid_csv_headers_or_rows(tmp_path, data):
    path = tmp_path / "invalid.csv"
    path.write_bytes(data)

    with pytest.raises(Error):
        list(limits.iter_csv_records(path))


def test_missing_csv_file(tmp_path):
    with pytest.raises(Error, match="Unable to read"):
        list(
            limits.iter_csv_records(
                tmp_path / "private.csv"
            )
        )


@pytest.mark.parametrize(
    "value",
    [
        {},
        {"user": "admin"},
        {"items": [1, 2, 3]},
        {"nested": {"active": True}},
        {"value": None},
        {"number": 1.5},
        {"text": "{}[]"},
        {"text": 'escaped " quote'},
        {"text": "backslash \\"},
        {"text": "é🙂"},
    ],
)
def test_valid_json_objects(value):
    text = json.dumps(value)

    assert limits.decode_json_object(text) == value


@pytest.mark.parametrize(
    "text",
    [
        "",
        "{",
        "}",
        '{"a":1',
        '{"a":}',
        '{"a":1,}',
        '{"a":1} trailing',
        '{"a":1}{"b":2}',
        "[]",
        "null",
        "true",
        "123",
        '{"a":1,"a":2}',
        '{"a":{"b":1,"b":2}}',
        '{"a":NaN}',
        '{"a":Infinity}',
        '{"a":-Infinity}',
        '{"a":1e9999}',
        '{"a":"\\u0000"}',
        '{"a":"\\ud800"}',
        '{"\\u0000":1}',
        '{"\\ud800":1}',
        '{"a":[1,2}',
        '{"a":"unterminated}',
        '{"a":"\\q"}',
    ],
)
def test_rejected_json_objects(text):
    with pytest.raises(Error):
        limits.decode_json_object(text)


def test_json_exact_byte_boundary():
    text = '{"a":"é"}'
    size = len(text.encode("utf-8"))

    assert limits.decode_json_object(
        text,
        max_bytes=size,
    ) == {"a": "é"}

    with pytest.raises(Error):
        limits.decode_json_object(
            text,
            max_bytes=size - 1,
        )


def test_json_exact_depth_boundary():
    text = '{"a":[{"b":1}]}'

    assert limits.decode_json_object(
        text,
        max_depth=3,
    ) == {"a": [{"b": 1}]}

    with pytest.raises(Error):
        limits.decode_json_object(
            text,
            max_depth=2,
        )


def test_deep_json_rejected_before_decoding(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("Decoder must not run for excessive nesting.")

    monkeypatch.setattr(limits.json, "loads", forbidden)

    text = '{"a":' + "[" * 40 + "0" + "]" * 40 + "}"

    with pytest.raises(Error, match="nesting"):
        limits.decode_json_object(text)


def test_json_brackets_inside_strings():
    text = json.dumps({
        "message": "[" * 100 + "}" * 100
    })

    result = limits.decode_json_object(
        text,
        max_depth=1,
    )

    assert result["message"] == "[" * 100 + "}" * 100


def test_json_error_does_not_expose_input():
    text = '{"secret-marker":invalid}'

    with pytest.raises(Error) as error:
        limits.decode_json_object(text)

    assert "secret-marker" not in str(error.value)


def test_csv_error_does_not_expose_input():
    stream = io.BytesIO(
        b'"private-marker\n'
    )

    with pytest.raises(Error) as error:
        list(limits.iter_csv_rows(stream))

    assert "private-marker" not in str(error.value)


def test_csv_column_limit_boundary():
    valid = ["a"] * 256

    assert limits.validate_csv_row(valid) == valid

    with pytest.raises(Error):
        limits.validate_csv_row(["a"] * 257)


def test_json_default_depth_boundary():
    valid = '{"a":' + "[" * 31 + "0" + "]" * 31 + "}"

    assert isinstance(
        limits.decode_json_object(valid),
        dict,
    )

    invalid = '{"a":' + "[" * 32 + "0" + "]" * 32 + "}"

    with pytest.raises(Error):
        limits.decode_json_object(invalid)