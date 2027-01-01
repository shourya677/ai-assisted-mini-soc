"""Secure HTTP cookie handling for Mini SOC authentication."""

import hmac
import time

from starlette.responses import Response

from backend.auth.http_config import HttpAuthConfig

from backend.auth.session_service import IssuedSession

from backend.auth.token_service import (
    InvalidTokenError,
    validate_token,
)


class CookieSecurityError(ValueError):
    """Authentication cookie security validation failed."""


def _validate_response(response: Response) -> None:

    if not isinstance(response, Response):

        raise CookieSecurityError(
            "Invalid authentication response."
        )


def _validate_configuration(
    config: HttpAuthConfig,
) -> None:

    if not isinstance(config, HttpAuthConfig):

        raise CookieSecurityError(
            "Invalid HTTP authentication configuration."
        )


def _validate_issued_session(
    issued: IssuedSession,
    config: HttpAuthConfig,
) -> int:
    """Validate credentials and calculate remaining lifetime."""

    if not isinstance(issued, IssuedSession):

        raise CookieSecurityError(
            "Invalid issued authentication session."
        )

    if (
        type(issued.session_id) is not int
        or issued.session_id <= 0
        or type(issued.user_id) is not int
        or issued.user_id <= 0
    ):

        raise CookieSecurityError(
            "Invalid issued authentication session."
        )

    try:

        validate_token(issued.session_token)

        validate_token(issued.csrf_token)

    except InvalidTokenError:

        raise CookieSecurityError(
            "Invalid authentication credentials."
        ) from None

    if hmac.compare_digest(
        issued.session_token,
        issued.csrf_token,
    ):

        raise CookieSecurityError(
            "Authentication credentials must be independent."
        )

    if (
        type(issued.created_at) is not int
        or type(issued.expires_at) is not int
        or issued.created_at < 0
        or issued.expires_at <= issued.created_at
    ):

        raise CookieSecurityError(
            "Invalid authentication session lifetime."
        )

    lifetime = (
        issued.expires_at - issued.created_at
    )

    if lifetime > config.session_absolute_timeout:

        raise CookieSecurityError(
            "Invalid authentication session lifetime."
        )

    now = int(time.time())

    if issued.created_at > now:

        raise CookieSecurityError(
            "Invalid authentication session timestamp."
        )

    remaining = issued.expires_at - now

    if remaining <= 0:

        raise CookieSecurityError(
            "Authentication session has expired."
        )

    return min(
        remaining,
        config.cookie_max_age,
    )


def apply_authentication_headers(
    response: Response,
    *,
    config: HttpAuthConfig,
) -> None:
    """Prevent caching of sensitive authentication responses."""

    _validate_response(response)

    _validate_configuration(config)

    for name, value in (
        config.authentication_response_headers().items()
    ):

        response.headers[name] = value


def set_authentication_cookies(
    response: Response,
    issued: IssuedSession,
    *,
    config: HttpAuthConfig,
) -> None:
    """Issue session and CSRF cookies after successful login."""

    _validate_response(response)

    _validate_configuration(config)

    remaining = _validate_issued_session(
        issued,
        config,
    )

    session_options = (
        config.session_cookie_options()
    )

    csrf_options = (
        config.csrf_cookie_options()
    )

    # Never extend the server-side absolute session lifetime.

    session_options["max_age"] = remaining

    csrf_options["max_age"] = remaining

    response.set_cookie(
        key=config.session_cookie_name,
        value=issued.session_token,
        **session_options,
    )

    response.set_cookie(
        key=config.csrf_cookie_name,
        value=issued.csrf_token,
        **csrf_options,
    )

    apply_authentication_headers(
        response,
        config=config,
    )


def clear_authentication_cookies(
    response: Response,
    *,
    config: HttpAuthConfig,
) -> None:
    """Remove authentication cookies using matching attributes."""

    _validate_response(response)

    _validate_configuration(config)

    response.delete_cookie(
        key=config.session_cookie_name,
        **config.session_cookie_delete_options(),
    )

    response.delete_cookie(
        key=config.csrf_cookie_name,
        **config.csrf_cookie_delete_options(),
    )

    apply_authentication_headers(
        response,
        config=config,
    )


def get_cookie_configuration(
    config: HttpAuthConfig,
) -> dict:
    """Return cookie policy without exposing authentication tokens."""

    _validate_configuration(config)

    return {
        "environment": config.environment,
        "session_cookie_name": config.session_cookie_name,
        "csrf_cookie_name": config.csrf_cookie_name,
        "csrf_header_name": config.csrf_header_name,
        "session_cookie_options":
            config.session_cookie_options(),
        "csrf_cookie_options":
            config.csrf_cookie_options(),
        "session_idle_timeout":
            config.session_idle_timeout,
        "session_absolute_timeout":
            config.session_absolute_timeout,
        "authentication_response_headers":
            config.authentication_response_headers(),
    }
