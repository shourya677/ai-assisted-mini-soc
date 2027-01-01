"""Bounded streaming JSON objects, arrays and JSON Lines."""

import codecs
from pathlib import Path
from typing import BinaryIO, Iterator

from backend.security.parser_limits import (
    JSON_READ_CHUNK_BYTES,
    MAX_JSON_DEPTH,
    MAX_JSON_OBJECT_BYTES,
    ParserSecurityError,
    decode_json_object,
)


JSON_WHITESPACE = " \t\r\n"


def _validate_limit(value):
    if type(value) is not int or value < 1:
        raise ValueError("Invalid JSON streaming limit.")

    return value


class _CharacterStream:
    """Incrementally decode UTF-8 using bounded binary reads."""

    def __init__(self, stream, chunk_size):
        self.stream = stream
        self.chunk_size = _validate_limit(chunk_size)

        self.decoder = codecs.getincrementaldecoder(
            "utf-8-sig"
        )(errors="strict")

        self.buffer = ""
        self.position = 0
        self.eof = False

    def peek(self):
        while self.position >= len(self.buffer):

            if self.eof:
                return None

            try:
                raw = self.stream.read(self.chunk_size)

                if raw:
                    self.buffer = self.decoder.decode(
                        raw,
                        final=False,
                    )
                else:
                    self.eof = True

                    self.buffer = self.decoder.decode(
                        b"",
                        final=True,
                    )

            except UnicodeError:
                raise ParserSecurityError(
                    "Invalid UTF-8 content."
                ) from None

            self.position = 0

        return self.buffer[self.position]

    def take(self):
        char = self.peek()

        if char is not None:
            self.position += 1

        return char

    def skip_whitespace(self):
        """Return whether consumed whitespace included a newline."""

        newline = False

        while True:
            char = self.peek()

            if char is None or char not in JSON_WHITESPACE:
                return newline

            if char in "\r\n":
                newline = True

            self.take()


def _read_object(source, max_bytes, max_depth):
    if source.peek() != "{":
        raise ParserSecurityError(
            "JSON record must be an object."
        )

    characters = []
    stack = []
    size = 0
    in_string = False
    escaped = False
    multiline = False

    while True:
        char = source.take()

        if char is None:
            raise ParserSecurityError(
                "Incomplete JSON record."
            )

        size += len(char.encode("utf-8"))

        if size > max_bytes:
            raise ParserSecurityError(
                "JSON record exceeds the permitted size."
            )

        characters.append(char)

        if char in "\r\n":
            multiline = True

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

            if not stack:
                record = decode_json_object(
                    "".join(characters),
                    max_bytes=max_bytes,
                    max_depth=max_depth,
                )

                return record, multiline


def iter_json_objects(
    stream: BinaryIO,
    *,
    max_bytes: int = MAX_JSON_OBJECT_BYTES,
    max_depth: int = MAX_JSON_DEPTH,
    chunk_size: int = JSON_READ_CHUNK_BYTES,
) -> Iterator[dict]:
    """Stream JSON objects without retaining the entire document.

    Supported formats:
    - One JSON object, optionally formatted across multiple lines.
    - An array containing JSON objects.
    - JSON Lines, with one object per physical line.

    Consumers must exhaust the iterator to validate the full input.
    """

    _validate_limit(max_bytes)
    _validate_limit(max_depth)
    _validate_limit(chunk_size)

    source = _CharacterStream(stream, chunk_size)

    source.skip_whitespace()
    first = source.peek()

    if first is None:
        raise ParserSecurityError("JSON file is empty.")

    if first == "[":

        source.take()
        source.skip_whitespace()

        if source.peek() == "]":
            source.take()

        else:
            while True:
                record, _ = _read_object(
                    source,
                    max_bytes,
                    max_depth,
                )

                yield record

                source.skip_whitespace()
                separator = source.take()

                if separator == "]":
                    break

                if separator != ",":
                    raise ParserSecurityError(
                        "Expected JSON array separator."
                    )

                source.skip_whitespace()

                if source.peek() == "]":
                    raise ParserSecurityError(
                        "Trailing JSON array comma is not permitted."
                    )

        source.skip_whitespace()

        if source.peek() is not None:
            raise ParserSecurityError(
                "Unexpected content after JSON array."
            )

        return

    if first != "{":
        raise ParserSecurityError(
            "JSON input must contain objects."
        )

    record, multiline = _read_object(
        source,
        max_bytes,
        max_depth,
    )

    newline = source.skip_whitespace()

    if source.peek() is None:
        yield record
        return

    if multiline or not newline or source.peek() != "{":
        raise ParserSecurityError(
            "Unexpected content after JSON object."
        )

    yield record

    while True:
        record, multiline = _read_object(
            source,
            max_bytes,
            max_depth,
        )

        if multiline:
            raise ParserSecurityError(
                "JSON Lines records must occupy one physical line."
            )

        newline = source.skip_whitespace()
        next_char = source.peek()

        if next_char is None:
            yield record
            return

        if not newline or next_char != "{":
            raise ParserSecurityError(
                "Invalid JSON Lines record separator."
            )

        yield record


def iter_json_records(
    path: str | Path,
    *,
    max_bytes: int = MAX_JSON_OBJECT_BYTES,
    max_depth: int = MAX_JSON_DEPTH,
    chunk_size: int = JSON_READ_CHUNK_BYTES,
) -> Iterator[dict]:
    """Read bounded JSON records from a file."""

    try:
        with Path(path).open("rb") as stream:
            yield from iter_json_objects(
                stream,
                max_bytes=max_bytes,
                max_depth=max_depth,
                chunk_size=chunk_size,
            )

    except OSError:
        raise ParserSecurityError(
            "Unable to read the input file."
        ) from None
