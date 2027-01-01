
"""
HTTP authentication configuration for AI-Assisted Mini SOC.

Responsibilities:
- Deployment environment validation
- Trusted origin configuration
- Authentication cookie configuration
- Production HTTPS enforcement
- Fail-closed configuration loading

This module does not create sessions, modify databases,
read request headers or enforce authentication.
"""

import os

from collections.abc import Mapping
from dataclasses import dataclass
from urllib.parse import urlsplit

from backend.auth.csrf_service import (
    CSRF_HEADER_NAME,
    validate_trusted_origins,
)

from backend.auth.session_repository import (
    SESSION_ABSOLUTE_TIMEOUT,
    SESSION_IDLE_TIMEOUT,
)


# ==========================================
# ENVIRONMENT CONFIGURATION
# ==========================================

ENVIRONMENT_VARIABLE = "SOC_ENVIRONMENT"

TRUSTED_ORIGINS_VARIABLE = "SOC_TRUSTED_ORIGINS"

DEVELOPMENT = "development"

TESTING = "testing"

PRODUCTION = "production"

VALID_ENVIRONMENTS = frozenset({
    DEVELOPMENT,
    TESTING,
    PRODUCTION,
})


# ==========================================
# DEFAULT TRUSTED ORIGINS
# ==========================================

DEFAULT_DEVELOPMENT_ORIGINS = (
    "http://localhost:5173",
    "http://127.0.0.1:5173",
)

DEFAULT_TESTING_ORIGINS = (
    "http://testserver",
)

MAX_ORIGIN_CONFIGURATION_LENGTH = 16416


# ==========================================
# COOKIE CONFIGURATION
# ==========================================

SESSION_COOKIE_NAME = "soc_session"

CSRF_COOKIE_NAME = "soc_csrf"

COOKIE_PATH = "/"

COOKIE_SAMESITE = "lax"

COOKIE_DOMAIN = None

COOKIE_MAX_AGE = SESSION_ABSOLUTE_TIMEOUT


# ==========================================
# HTTP RESPONSE CONFIGURATION
# ==========================================

AUTH_CACHE_CONTROL = "no-store"

AUTH_PRAGMA = "no-cache"

CRYPTO_RETRY_AFTER_SECONDS = 1


# ==========================================
# CONFIGURATION EXCEPTION
# ==========================================

class HttpConfigurationError(ValueError):
    """Invalid HTTP authentication configuration."""


# ==========================================
# VALIDATION HELPERS
# ==========================================

def _validate_environment(environment: str) -> str:
    """Validate an explicitly supported environment."""

    if (
        not isinstance(environment, str)
        or environment not in VALID_ENVIRONMENTS
    ):
        raise HttpConfigurationError(
            "Invalid SOC deployment environment."
        )

    return environment


def _validate_environment_origins(
    environment: str,
    origins,
) -> frozenset[str]:
    """Validate origins against deployment security policy."""

    try:

        normalized = validate_trusted_origins(origins)

    except ValueError:

        raise HttpConfigurationError(
            "Invalid SOC trusted origin configuration."
        ) from None

    for origin in normalized:

        parsed = urlsplit(origin)

        if environment == PRODUCTION:

            if parsed.scheme != "https":

                raise HttpConfigurationError(
                    "Production trusted origins must use HTTPS."
                )

        elif environment == DEVELOPMENT:

            if (
                parsed.scheme == "http"
                and parsed.hostname not in {
                    "localhost",
                    "127.0.0.1",
                    "::1",
                }
            ):

                raise HttpConfigurationError(
                    "Development HTTP origins must be local."
                )

    return normalized


def _parse_origin_configuration(
    raw_origins: str,
) -> tuple[str, ...]:
    """Parse a comma-separated explicit origin allowlist."""

    if (
        not isinstance(raw_origins, str)
        or not raw_origins
        or len(raw_origins)
        > MAX_ORIGIN_CONFIGURATION_LENGTH
    ):

        raise HttpConfigurationError(
            "Invalid SOC trusted origin configuration."
        )

    origins = tuple(
        origin.strip(" ")
        for origin in raw_origins.split(",")
    )

    if not origins or any(not origin for origin in origins):

        raise HttpConfigurationError(
            "Invalid SOC trusted origin configuration."
        )

    return origins


# ==========================================
# IMMUTABLE HTTP CONFIGURATION
# ==========================================

@dataclass(frozen=True, slots=True)
class HttpAuthConfig:
    """Validated immutable HTTP authentication settings."""

    environment: str

    trusted_origins: frozenset[str]

    def __post_init__(self) -> None:

        environment = _validate_environment(
            self.environment
        )

        origins = _validate_environment_origins(
            environment,
            self.trusted_origins,
        )

        object.__setattr__(
            self,
            "trusted_origins",
            origins,
        )

    @property
    def is_production(self) -> bool:

        return self.environment == PRODUCTION

    @property
    def secure_cookies(self) -> bool:

        return self.is_production

    @property
    def session_cookie_name(self) -> str:

        return SESSION_COOKIE_NAME

    @property
    def csrf_cookie_name(self) -> str:

        return CSRF_COOKIE_NAME

    @property
    def csrf_header_name(self) -> str:

        return CSRF_HEADER_NAME

    @property
    def cookie_max_age(self) -> int:

        return COOKIE_MAX_AGE

    @property
    def session_idle_timeout(self) -> int:

        return SESSION_IDLE_TIMEOUT

    @property
    def session_absolute_timeout(self) -> int:

        return SESSION_ABSOLUTE_TIMEOUT

    def session_cookie_options(self) -> dict:
        """Return options compatible with Response.set_cookie."""

        return {
            "max_age": self.cookie_max_age,
            "path": COOKIE_PATH,
            "domain": COOKIE_DOMAIN,
            "secure": self.secure_cookies,
            "httponly": True,
            "samesite": COOKIE_SAMESITE,
        }

    def csrf_cookie_options(self) -> dict:
        """Return options for the frontend-readable CSRF cookie."""

        return {
            "max_age": self.cookie_max_age,
            "path": COOKIE_PATH,
            "domain": COOKIE_DOMAIN,
            "secure": self.secure_cookies,
            "httponly": False,
            "samesite": COOKIE_SAMESITE,
        }

    def session_cookie_delete_options(self) -> dict:
        """Return matching options for session cookie deletion."""

        options = self.session_cookie_options()

        options.pop("max_age")

        return options

    def csrf_cookie_delete_options(self) -> dict:
        """Return matching options for CSRF cookie deletion."""

        options = self.csrf_cookie_options()

        options.pop("max_age")

        return options

    def cors_origins(self) -> list[str]:
        """Return a deterministic explicit CORS origin list."""

        return sorted(self.trusted_origins)

    def authentication_response_headers(self) -> dict:
        """Prevent caching of authentication responses."""

        return {
            "Cache-Control": AUTH_CACHE_CONTROL,
            "Pragma": AUTH_PRAGMA,
        }


# ==========================================
# CONFIGURATION LOADING
# ==========================================

def load_http_auth_config(
    environ: Mapping[str, str] | None = None,
) -> HttpAuthConfig:
    """
    Load and validate HTTP authentication configuration.

    Missing environment defaults to local development.

    Production requires an explicit HTTPS origin allowlist.

    An invalid explicitly supplied value never falls back
    to a permissive default.

    Environment variables are read only when this function
    is called.
    """

    source = os.environ if environ is None else environ

    if not isinstance(source, Mapping):

        raise HttpConfigurationError(
            "Invalid SOC environment configuration."
        )

    environment = _validate_environment(
        source.get(
            ENVIRONMENT_VARIABLE,
            DEVELOPMENT,
        )
    )

    if TRUSTED_ORIGINS_VARIABLE in source:

        origins = _parse_origin_configuration(
            source[TRUSTED_ORIGINS_VARIABLE]
        )

    elif environment == DEVELOPMENT:

        origins = DEFAULT_DEVELOPMENT_ORIGINS

    elif environment == TESTING:

        origins = DEFAULT_TESTING_ORIGINS

    else:

        raise HttpConfigurationError(
            "Production requires explicit trusted origins."
        )

    return HttpAuthConfig(
        environment=environment,
        trusted_origins=origins,
    )


# ==========================================
# SAFE CONFIGURATION INSPECTION
# ==========================================

def get_http_auth_configuration(
    config: HttpAuthConfig,
) -> dict:
    """Return non-sensitive HTTP security settings."""

    if not isinstance(config, HttpAuthConfig):

        raise HttpConfigurationError(
            "Invalid HTTP authentication configuration."
        )

    return {
        "environment": config.environment,
        "trusted_origins": config.cors_origins(),
        "session_cookie_name": config.session_cookie_name,
        "csrf_cookie_name": config.csrf_cookie_name,
        "csrf_header_name": config.csrf_header_name,
        "secure_cookies": config.secure_cookies,
        "session_cookie_httponly": True,
        "csrf_cookie_httponly": False,
        "cookie_samesite": COOKIE_SAMESITE,
        "cookie_path": COOKIE_PATH,
        "cookie_host_only": True,
        "cookie_max_age_seconds": config.cookie_max_age,
        "session_idle_timeout_seconds":
            config.session_idle_timeout,
        "session_absolute_timeout_seconds":
            config.session_absolute_timeout,
        "authentication_cache_control":
            AUTH_CACHE_CONTROL,
    }
