"""Extract unambiguous authentication credentials from HTTP requests."""

from dataclasses import dataclass, field

from starlette.requests import Request

from backend.auth.http_config import HttpAuthConfig

from backend.auth.token_service import (
    InvalidTokenError,
    validate_token,
)


MAX_COOKIE_HEADER_BYTES = 8192
MAX_COOKIE_HEADER_COUNT = 16
MAX_COOKIE_PAIRS = 128

MAX_ORIGIN_HEADER_BYTES = 512
MAX_TOKEN_HEADER_BYTES = 128


class CredentialExtractionError(ValueError):
    """Incoming authentication credentials are malformed or ambiguous."""


@dataclass(frozen=True, slots=True)
class RequestCredentials:
    """Request credentials with sensitive fields excluded from repr."""

    session_token: str | None = field(repr=False)
    csrf_token: str | None = field(repr=False)
    origin: str | None = field(repr=False)


def _validate_request(request: Request) -> None:

    if not isinstance(request, Request):

        raise CredentialExtractionError(
            "Invalid authentication request."
        )


def _validate_configuration(
    config: HttpAuthConfig,
) -> None:

    if not isinstance(config, HttpAuthConfig):

        raise CredentialExtractionError(
            "Invalid HTTP authentication configuration."
        )


def _header_values(
    request: Request,
    name: str,
) -> list[bytes]:
    """Read raw headers without collapsing duplicate values."""

    expected = name.lower().encode("ascii")

    return [
        value
        for key, value in request.scope.get("headers", [])
        if key.lower() == expected
    ]


def _decode_header(
    value: bytes,
    *,
    maximum: int,
) -> str:

    if not value or len(value) > maximum:

        raise CredentialExtractionError(
            "Invalid authentication request header."
        )

    try:

        decoded = value.decode("ascii")

    except UnicodeDecodeError:

        raise CredentialExtractionError(
            "Invalid authentication request header."
        ) from None

    if any(
        ord(character) < 32
        or ord(character) == 127
        for character in decoded
    ):

        raise CredentialExtractionError(
            "Invalid authentication request header."
        )

    return decoded


def _single_header(
    request: Request,
    name: str,
    *,
    maximum: int,
) -> str | None:

    values = _header_values(
        request,
        name,
    )

    if not values:

        return None

    if len(values) != 1:

        raise CredentialExtractionError(
            "Ambiguous authentication request header."
        )

    return _decode_header(
        values[0],
        maximum=maximum,
    )


def _validate_credential_token(
    value: str,
) -> str:

    try:

        return validate_token(value)

    except InvalidTokenError:

        raise CredentialExtractionError(
            "Invalid authentication credential."
        ) from None


def extract_session_token(
    request: Request,
    *,
    config: HttpAuthConfig,
) -> str | None:
    """Extract exactly one canonical session cookie when present."""

    _validate_request(request)

    _validate_configuration(config)

    headers = _header_values(
        request,
        "cookie",
    )

    if not headers:

        return None

    if len(headers) > MAX_COOKIE_HEADER_COUNT:

        raise CredentialExtractionError(
            "Too many cookie headers."
        )

    if sum(map(len, headers)) > MAX_COOKIE_HEADER_BYTES:

        raise CredentialExtractionError(
            "Cookie headers exceed the permitted size."
        )

    matches = []

    pair_count = 0

    for raw_header in headers:

        header = _decode_header(
            raw_header,
            maximum=MAX_COOKIE_HEADER_BYTES,
        )

        for segment in header.split(";"):

            segment = segment.strip(" ")

            if not segment:

                continue

            pair_count += 1

            if pair_count > MAX_COOKIE_PAIRS:

                raise CredentialExtractionError(
                    "Too many request cookies."
                )

            name, separator, value = segment.partition("=")

            normalized_name = name.strip(" ")

            if normalized_name != config.session_cookie_name:

                continue

            if (
                not separator
                or name != normalized_name
                or not value
            ):

                raise CredentialExtractionError(
                    "Invalid session cookie."
                )

            matches.append(value)

            if len(matches) > 1:

                raise CredentialExtractionError(
                    "Ambiguous session cookie."
                )

    if not matches:

        return None

    return _validate_credential_token(
        matches[0]
    )


def extract_csrf_token(
    request: Request,
    *,
    config: HttpAuthConfig,
) -> str | None:
    """Extract the CSRF header without using cookie or query fallback."""

    _validate_request(request)

    _validate_configuration(config)

    value = _single_header(
        request,
        config.csrf_header_name,
        maximum=MAX_TOKEN_HEADER_BYTES,
    )

    if value is None:

        return None

    return _validate_credential_token(value)


def extract_origin(
    request: Request,
) -> str | None:
    """Extract one bounded Origin header without trusting its value."""

    _validate_request(request)

    return _single_header(
        request,
        "origin",
        maximum=MAX_ORIGIN_HEADER_BYTES,
    )


def extract_request_credentials(
    request: Request,
    *,
    config: HttpAuthConfig,
) -> RequestCredentials:
    """Extract credentials for subsequent authentication and CSRF checks."""

    _validate_request(request)

    _validate_configuration(config)

    return RequestCredentials(
        session_token=extract_session_token(
            request,
            config=config,
        ),
        csrf_token=extract_csrf_token(
            request,
            config=config,
        ),
        origin=extract_origin(request),
    )
