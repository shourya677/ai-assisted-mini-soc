
"""
Session-bound CSRF protection for AI-Assisted Mini SOC.

Responsibilities:
- HTTP method classification
- Strict trusted-origin validation
- Session-bound CSRF token verification
- Login origin validation
- Safe CSRF rejection messages

This module is independent of FastAPI.
"""

import ipaddress
import re

from urllib.parse import urlsplit

from backend.auth.session_service import (
    SessionIdentity,
    verify_session_csrf,
)


# ==========================================
# SECURITY CONFIGURATION
# ==========================================

CSRF_HEADER_NAME = "X-CSRF-Token"

SAFE_HTTP_METHODS = frozenset({
    "GET",
    "HEAD",
    "OPTIONS",
})

HTTP_METHOD_PATTERN = re.compile(
    r"[A-Z]{1,32}",
    re.ASCII,
)

HOST_LABEL_PATTERN = re.compile(
    r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?",
    re.ASCII,
)

MAX_ORIGIN_LENGTH = 512

MAX_TRUSTED_ORIGINS = 32


# ==========================================
# CSRF EXCEPTION
# ==========================================

class CsrfProtectionError(RuntimeError):
    """Generic CSRF security rejection."""

    def __init__(self):

        super().__init__(
            "Request security validation failed."
        )


# ==========================================
# HTTP METHOD CLASSIFICATION
# ==========================================

def normalize_http_method(method: str) -> str:
    """Validate and normalize an HTTP method."""

    if not isinstance(method, str):

        raise CsrfProtectionError()

    if not method.isascii():

        raise CsrfProtectionError()

    normalized = method.upper()

    if HTTP_METHOD_PATTERN.fullmatch(
        normalized
    ) is None:

        raise CsrfProtectionError()

    return normalized


def requires_csrf_protection(method: str) -> bool:
    """
    Require CSRF protection for every method
    except explicitly recognized safe methods.
    """

    normalized = normalize_http_method(method)

    return normalized not in SAFE_HTTP_METHODS


# ==========================================
# ORIGIN HOST VALIDATION
# ==========================================

def _normalize_host(host: str) -> str:
    """Validate an IPv4, IPv6 or DNS hostname."""

    if not host or not host.isascii():

        raise ValueError("Invalid origin host.")

    if "%" in host:

        raise ValueError("Invalid origin host.")

    try:

        address = ipaddress.ip_address(host)

    except ValueError:

        address = None

    if address is not None:

        if address.version == 6:

            return f"[{address.compressed}]"

        return str(address)

    if len(host) > 253:

        raise ValueError("Invalid origin host.")

    labels = host.split(".")

    if not all(
        HOST_LABEL_PATTERN.fullmatch(label)
        for label in labels
    ):

        raise ValueError("Invalid origin host.")

    # Reject ambiguous numeric host representations.

    if labels[-1].isdigit():

        raise ValueError("Invalid origin host.")

    return host.lower()


# ==========================================
# ORIGIN NORMALIZATION
# ==========================================

def normalize_origin(origin: str) -> str:
    """
    Validate a serialized HTTP or HTTPS origin.

    Origins must not contain credentials, paths,
    query strings, fragments or wildcard hosts.
    """

    if (
        not isinstance(origin, str)
        or not origin
        or len(origin) > MAX_ORIGIN_LENGTH
        or not origin.isascii()
    ):

        raise ValueError("Invalid origin.")

    if any(
        ord(character) <= 32
        or ord(character) == 127
        for character in origin
    ):

        raise ValueError("Invalid origin.")

    if any(
        character in origin
        for character in ("\\", "?", "#", ",", "%")
    ):

        raise ValueError("Invalid origin.")

    try:

        parsed = urlsplit(origin)

        scheme = parsed.scheme.lower()

        if scheme not in {"http", "https"}:

            raise ValueError("Invalid origin.")

        if not parsed.netloc:

            raise ValueError("Invalid origin.")

        if (
            parsed.username is not None
            or parsed.password is not None
            or parsed.path
            or parsed.query
            or parsed.fragment
        ):

            raise ValueError("Invalid origin.")

        if parsed.netloc.endswith(":"):

            raise ValueError("Invalid origin.")

        hostname = parsed.hostname

        if hostname is None:

            raise ValueError("Invalid origin.")

        host = _normalize_host(hostname)

        port = parsed.port

        # Reject malformed authority syntax, including
        # unexpected text following an IPv6 literal.

        authority = parsed.netloc

        if authority.startswith("["):

            if not host.startswith("["):

                raise ValueError("Invalid origin.")

            closing_index = authority.find("]")

            suffix = authority[closing_index + 1:]

            if suffix and not re.fullmatch(
                r":[0-9]+",
                suffix,
                re.ASCII,
            ):

                raise ValueError("Invalid origin.")

        elif "[" in authority or "]" in authority:

            raise ValueError("Invalid origin.")

        if port is not None:

            if not 1 <= port <= 65535:

                raise ValueError("Invalid origin.")

        default_port = (
            443 if scheme == "https" else 80
        )

        if port is None or port == default_port:

            return f"{scheme}://{host}"

        return f"{scheme}://{host}:{port}"

    except (ValueError, UnicodeError):

        raise ValueError("Invalid origin.") from None


# ==========================================
# TRUSTED ORIGIN CONFIGURATION
# ==========================================

def validate_trusted_origins(
    origins,
) -> frozenset[str]:
    """
    Validate a non-empty explicit origin allowlist.

    Wildcards and malformed entries are rejected.
    """

    if not isinstance(
        origins,
        (list, tuple, set, frozenset),
    ):

        raise ValueError(
            "Invalid trusted origin configuration."
        )

    if not 1 <= len(origins) <= MAX_TRUSTED_ORIGINS:

        raise ValueError(
            "Invalid trusted origin configuration."
        )

    try:

        normalized = frozenset(
            normalize_origin(origin)
            for origin in origins
        )

    except ValueError:

        raise ValueError(
            "Invalid trusted origin configuration."
        ) from None

    return normalized


def is_trusted_origin(
    origin: str,
    *,
    trusted_origins,
) -> bool:
    """
    Compare a request origin against the
    explicitly configured trusted origins.
    """

    allowed = validate_trusted_origins(
        trusted_origins
    )

    try:

        normalized = normalize_origin(origin)

    except ValueError:

        return False

    return normalized in allowed


# ==========================================
# LOGIN CSRF PROTECTION
# ==========================================

def enforce_login_origin(
    origin: str,
    *,
    trusted_origins,
) -> None:
    """
    Require a trusted origin before processing login.

    Login has no existing authenticated session,
    so session-bound token verification is not
    applicable at this stage.
    """

    if not is_trusted_origin(
        origin,
        trusted_origins=trusted_origins,
    ):

        raise CsrfProtectionError()


# ==========================================
# SESSION-BOUND CSRF VERIFICATION
# ==========================================

def enforce_session_csrf(
    method: str,
    *,
    origin: str | None,
    csrf_token: str | None,
    identity: SessionIdentity | None,
    trusted_origins,
) -> None:
    """
    Enforce origin and session-bound CSRF checks
    for state-changing authenticated requests.

    The identity must be obtained from a fresh
    active-session lookup by the calling layer.

    This function does not refresh session activity,
    perform database writes or authorize user roles.
    """

    allowed = validate_trusted_origins(
        trusted_origins
    )

    if not requires_csrf_protection(method):

        return

    if not isinstance(identity, SessionIdentity):

        raise CsrfProtectionError()

    if not is_trusted_origin(
        origin,
        trusted_origins=allowed,
    ):

        raise CsrfProtectionError()

    if not verify_session_csrf(
        identity,
        csrf_token,
    ):

        raise CsrfProtectionError()


# ==========================================
# PUBLIC SECURITY CONFIGURATION
# ==========================================

def get_csrf_configuration() -> dict:
    """Return non-sensitive CSRF configuration."""

    return {
        "enabled": True,
        "header_name": CSRF_HEADER_NAME,
        "safe_methods": sorted(SAFE_HTTP_METHODS),
        "session_bound": True,
        "origin_validation": True,
        "require_origin_for_unsafe_methods": True,
        "login_origin_validation": True,
        "token_storage": "sha256",
        "refresh_session_activity": False,
        "max_trusted_origins": MAX_TRUSTED_ORIGINS,
    }
