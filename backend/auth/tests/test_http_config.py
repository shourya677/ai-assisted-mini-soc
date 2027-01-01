
"""
Security regression tests for HTTP authentication configuration.

These tests do not require a running API, database,
network connection or real user credentials.
"""

from dataclasses import FrozenInstanceError

import pytest

from backend.auth.csrf_service import CSRF_HEADER_NAME

from backend.auth.session_repository import (
    SESSION_ABSOLUTE_TIMEOUT,
    SESSION_IDLE_TIMEOUT,
)

from backend.auth.http_config import (
    AUTH_CACHE_CONTROL,
    COOKIE_DOMAIN,
    COOKIE_MAX_AGE,
    COOKIE_PATH,
    COOKIE_SAMESITE,
    CSRF_COOKIE_NAME,
    DEFAULT_DEVELOPMENT_ORIGINS,
    DEFAULT_TESTING_ORIGINS,
    DEVELOPMENT,
    ENVIRONMENT_VARIABLE,
    HttpAuthConfig,
    HttpConfigurationError,
    PRODUCTION,
    SESSION_COOKIE_NAME,
    TESTING,
    TRUSTED_ORIGINS_VARIABLE,
    get_http_auth_configuration,
    load_http_auth_config,
)


# ==========================================
# TEST FIXTURES
# ==========================================

@pytest.fixture
def development_config():

    return load_http_auth_config({})


@pytest.fixture
def testing_config():

    return load_http_auth_config({
        ENVIRONMENT_VARIABLE: TESTING,
    })


@pytest.fixture
def production_config():

    return load_http_auth_config({
        ENVIRONMENT_VARIABLE: PRODUCTION,
        TRUSTED_ORIGINS_VARIABLE:
            "https://soc.example.com",
    })


# ==========================================
# ENVIRONMENT VALIDATION
# ==========================================

def test_default_environment_is_development(
    development_config,
):

    assert development_config.environment == DEVELOPMENT


@pytest.mark.parametrize(
    "environment",
    [DEVELOPMENT, TESTING, PRODUCTION],
)
def test_supported_environments(environment):

    config = load_http_auth_config({
        ENVIRONMENT_VARIABLE: environment,
        TRUSTED_ORIGINS_VARIABLE:
            "https://soc.example.com",
    })

    assert config.environment == environment


@pytest.mark.parametrize(
    "environment",
    [
        "",
        "dev",
        "prod",
        "staging",
        "Production",
        "DEVELOPMENT",
        " production",
        "production ",
        "production\n",
        "production\x00",
        None,
        True,
        123,
        [],
        {},
    ],
)
def test_invalid_environment_rejected(environment):

    with pytest.raises(HttpConfigurationError):

        load_http_auth_config({
            ENVIRONMENT_VARIABLE: environment,
        })


@pytest.mark.parametrize(
    "source",
    [
        "",
        "development",
        123,
        True,
        [],
        (),
    ],
)
def test_invalid_environment_source_rejected(source):

    with pytest.raises(HttpConfigurationError):

        load_http_auth_config(source)


def test_configuration_is_immutable(
    development_config,
):

    with pytest.raises(FrozenInstanceError):

        development_config.environment = PRODUCTION


# ==========================================
# DEFAULT TRUSTED ORIGINS
# ==========================================

def test_default_development_origins(
    development_config,
):

    assert development_config.trusted_origins == (
        frozenset(DEFAULT_DEVELOPMENT_ORIGINS)
    )


def test_default_testing_origins(testing_config):

    assert testing_config.trusted_origins == (
        frozenset(DEFAULT_TESTING_ORIGINS)
    )


def test_production_requires_explicit_origins():

    with pytest.raises(
        HttpConfigurationError,
        match="Production requires explicit trusted origins",
    ):

        load_http_auth_config({
            ENVIRONMENT_VARIABLE: PRODUCTION,
        })


# ==========================================
# VALID TRUSTED ORIGINS
# ==========================================

@pytest.mark.parametrize(
    "raw_origin, expected",
    [
        (
            "https://soc.example.com",
            "https://soc.example.com",
        ),
        (
            "HTTPS://SOC.EXAMPLE.COM",
            "https://soc.example.com",
        ),
        (
            "https://soc.example.com:443",
            "https://soc.example.com",
        ),
        (
            "https://soc.example.com:8443",
            "https://soc.example.com:8443",
        ),
        (
            "http://localhost:5173",
            "http://localhost:5173",
        ),
        (
            "http://127.0.0.1:5173",
            "http://127.0.0.1:5173",
        ),
        (
            "http://[::1]:5173",
            "http://[::1]:5173",
        ),
        (
            "http://localhost:80",
            "http://localhost",
        ),
        (
            " https://soc.example.com ",
            "https://soc.example.com",
        ),
    ],
)
def test_origin_normalization(raw_origin, expected):

    config = load_http_auth_config({
        TRUSTED_ORIGINS_VARIABLE: raw_origin,
    })

    assert config.trusted_origins == frozenset({
        expected,
    })


def test_multiple_trusted_origins():

    config = load_http_auth_config({
        TRUSTED_ORIGINS_VARIABLE:
            "http://localhost:5173, "
            "http://127.0.0.1:5173",
    })

    assert len(config.trusted_origins) == 2


def test_duplicate_origins_are_normalized():

    config = load_http_auth_config({
        TRUSTED_ORIGINS_VARIABLE:
            "https://soc.example.com,"
            "https://SOC.EXAMPLE.COM:443",
    })

    assert config.trusted_origins == frozenset({
        "https://soc.example.com",
    })


def test_explicit_origins_replace_defaults():

    config = load_http_auth_config({
        TRUSTED_ORIGINS_VARIABLE:
            "http://localhost:3000",
    })

    assert config.trusted_origins == frozenset({
        "http://localhost:3000",
    })


def test_origins_are_immutable(
    development_config,
):

    assert isinstance(
        development_config.trusted_origins,
        frozenset,
    )


# ==========================================
# INVALID TRUSTED ORIGINS
# ==========================================

@pytest.mark.parametrize(
    "raw_origins",
    [
        "",
        " ",
        "*",
        "null",
        "localhost:5173",
        "https://*.example.com",
        "https://example.com/",
        "https://example.com/path",
        "https://example.com?query=1",
        "https://example.com#fragment",
        "https://user@example.com",
        "https://user:password@example.com",
        "ftp://example.com",
        "javascript:alert(1)",
        "https://example.com:0",
        "https://example.com:65536",
        "https://example.com:",
        "https://example.com:abc",
        "https://example.com\\path",
        "https://example.com%00",
        "https://example.com\x00",
        "https://example.com\n",
        "\thttps://example.com",
        "https://example.com\r\n",
        "https://example.com,",
        ",https://example.com",
        "https://example.com,,https://other.example.com",
        "https://example.com, ",
        "https://example.com,*",
        "https://example.com,null",
        "https://example.com https://other.example.com",
        "https://",
        "https:///example.com",
        "https://[::1",
        "https://[::1]invalid",
        "https://example..com",
        "https://-example.com",
        "https://example-.com",
        "https://example_com",
        "https://éxample.com",
        "https://example.com.",
        "https://127.1",
        "https://2130706433",
        "https://127.000.000.001",
        None,
        True,
        123,
        [],
        {},
    ],
)
def test_invalid_origin_configuration(raw_origins):

    with pytest.raises(HttpConfigurationError):

        load_http_auth_config({
            TRUSTED_ORIGINS_VARIABLE: raw_origins,
        })


def test_excessive_origin_configuration_rejected():

    with pytest.raises(HttpConfigurationError):

        load_http_auth_config({
            TRUSTED_ORIGINS_VARIABLE: "a" * 20000,
        })


def test_maximum_origin_count_accepted():

    origins = ",".join(
        f"https://soc{i}.example.com"
        for i in range(32)
    )

    config = load_http_auth_config({
        TRUSTED_ORIGINS_VARIABLE: origins,
    })

    assert len(config.trusted_origins) == 32


def test_excessive_origin_count_rejected():

    origins = ",".join(
        f"https://soc{i}.example.com"
        for i in range(33)
    )

    with pytest.raises(HttpConfigurationError):

        load_http_auth_config({
            TRUSTED_ORIGINS_VARIABLE: origins,
        })


# ==========================================
# PRODUCTION HTTPS ENFORCEMENT
# ==========================================

@pytest.mark.parametrize(
    "origin",
    [
        "http://soc.example.com",
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "http://[::1]:5173",
        "https://soc.example.com,http://other.example.com",
    ],
)
def test_production_rejects_http_origins(origin):

    with pytest.raises(
        HttpConfigurationError,
        match="Production trusted origins must use HTTPS",
    ):

        load_http_auth_config({
            ENVIRONMENT_VARIABLE: PRODUCTION,
            TRUSTED_ORIGINS_VARIABLE: origin,
        })


@pytest.mark.parametrize(
    "origin",
    [
        "https://soc.example.com",
        "https://soc.example.com:8443",
        "https://192.168.1.10",
        "https://[::1]",
    ],
)
def test_production_accepts_https_origins(origin):

    config = load_http_auth_config({
        ENVIRONMENT_VARIABLE: PRODUCTION,
        TRUSTED_ORIGINS_VARIABLE: origin,
    })

    assert config.secure_cookies is True


@pytest.mark.parametrize(
    "origin",
    [
        "http://example.com",
        "http://192.168.1.10:5173",
        "http://0.0.0.0:5173",
        "http://localhost.example.com:5173",
        "http://127.0.0.1.example.com:5173",
    ],
)
def test_development_rejects_nonlocal_http(origin):

    with pytest.raises(
        HttpConfigurationError,
        match="Development HTTP origins must be local",
    ):

        load_http_auth_config({
            TRUSTED_ORIGINS_VARIABLE: origin,
        })


# ==========================================
# DIRECT CONFIGURATION CONSTRUCTION
# ==========================================

def test_direct_construction_validates_environment():

    with pytest.raises(HttpConfigurationError):

        HttpAuthConfig(
            environment="invalid",
            trusted_origins=frozenset({
                "https://soc.example.com",
            }),
        )


def test_direct_construction_rejects_empty_origins():

    with pytest.raises(HttpConfigurationError):

        HttpAuthConfig(
            environment=DEVELOPMENT,
            trusted_origins=frozenset(),
        )


def test_direct_construction_enforces_production_https():

    with pytest.raises(HttpConfigurationError):

        HttpAuthConfig(
            environment=PRODUCTION,
            trusted_origins=frozenset({
                "http://localhost:5173",
            }),
        )


def test_direct_construction_normalizes_origins():

    config = HttpAuthConfig(
        environment=PRODUCTION,
        trusted_origins=frozenset({
            "https://SOC.EXAMPLE.COM:443",
        }),
    )

    assert config.trusted_origins == frozenset({
        "https://soc.example.com",
    })


# ==========================================
# COOKIE SECURITY CONFIGURATION
# ==========================================

@pytest.mark.parametrize(
    "environment, secure",
    [
        (DEVELOPMENT, False),
        (TESTING, False),
        (PRODUCTION, True),
    ],
)
def test_cookie_secure_flag(environment, secure):

    config = load_http_auth_config({
        ENVIRONMENT_VARIABLE: environment,
        TRUSTED_ORIGINS_VARIABLE:
            "https://soc.example.com",
    })

    assert config.secure_cookies is secure

    assert (
        config.session_cookie_options()["secure"]
        is secure
    )

    assert (
        config.csrf_cookie_options()["secure"]
        is secure
    )


def test_session_cookie_name(development_config):

    assert development_config.session_cookie_name == (
        SESSION_COOKIE_NAME
    )

    assert SESSION_COOKIE_NAME == "soc_session"


def test_csrf_cookie_name(development_config):

    assert development_config.csrf_cookie_name == (
        CSRF_COOKIE_NAME
    )

    assert CSRF_COOKIE_NAME == "soc_csrf"


def test_cookie_names_are_distinct():

    assert SESSION_COOKIE_NAME != CSRF_COOKIE_NAME


def test_session_cookie_is_httponly(
    development_config,
):

    assert (
        development_config.session_cookie_options()[
            "httponly"
        ]
        is True
    )


def test_csrf_cookie_is_frontend_readable(
    development_config,
):

    assert (
        development_config.csrf_cookie_options()[
            "httponly"
        ]
        is False
    )


@pytest.mark.parametrize(
    "method",
    [
        "session_cookie_options",
        "csrf_cookie_options",
    ],
)
def test_cookie_scope_and_samesite(
    production_config,
    method,
):

    options = getattr(production_config, method)()

    assert options["domain"] is None

    assert options["path"] == "/"

    assert options["samesite"] == "lax"

    assert options["max_age"] == 28800


def test_cookie_constants():

    assert COOKIE_DOMAIN is None

    assert COOKIE_PATH == "/"

    assert COOKIE_SAMESITE == "lax"


def test_cookie_options_return_independent_dictionaries(
    production_config,
):

    options = production_config.session_cookie_options()

    options["secure"] = False

    options["httponly"] = False

    fresh = production_config.session_cookie_options()

    assert fresh["secure"] is True

    assert fresh["httponly"] is True


# ==========================================
# COOKIE DELETION CONFIGURATION
# ==========================================

@pytest.mark.parametrize(
    "environment",
    [DEVELOPMENT, TESTING, PRODUCTION],
)
@pytest.mark.parametrize(
    "cookie_type",
    ["session", "csrf"],
)
def test_cookie_deletion_matches_creation(
    environment,
    cookie_type,
):

    config = load_http_auth_config({
        ENVIRONMENT_VARIABLE: environment,
        TRUSTED_ORIGINS_VARIABLE:
            "https://soc.example.com",
    })

    creation_options = getattr(
        config,
        f"{cookie_type}_cookie_options",
    )()

    deletion_options = getattr(
        config,
        f"{cookie_type}_cookie_delete_options",
    )()

    assert "max_age" not in deletion_options

    creation_options.pop("max_age")

    assert deletion_options == creation_options


# ==========================================
# SESSION AND CSRF CONFIGURATION
# ==========================================

def test_csrf_header_matches_existing_service(
    development_config,
):

    assert development_config.csrf_header_name == (
        CSRF_HEADER_NAME
    )

    assert CSRF_HEADER_NAME == "X-CSRF-Token"


def test_session_idle_timeout(
    development_config,
):

    assert development_config.session_idle_timeout == (
        SESSION_IDLE_TIMEOUT
    )

    assert SESSION_IDLE_TIMEOUT == 1800


def test_session_absolute_timeout(
    development_config,
):

    assert development_config.session_absolute_timeout == (
        SESSION_ABSOLUTE_TIMEOUT
    )

    assert SESSION_ABSOLUTE_TIMEOUT == 28800


def test_cookie_lifetime_matches_session_timeout(
    development_config,
):

    assert development_config.cookie_max_age == (
        SESSION_ABSOLUTE_TIMEOUT
    )

    assert COOKIE_MAX_AGE == SESSION_ABSOLUTE_TIMEOUT


# ==========================================
# CORS AND CACHE CONFIGURATION
# ==========================================

def test_cors_origins_are_sorted(
    development_config,
):

    assert development_config.cors_origins() == sorted(
        DEFAULT_DEVELOPMENT_ORIGINS
    )


def test_cors_origins_are_independent(
    development_config,
):

    origins = development_config.cors_origins()

    origins.append("*")

    assert "*" not in development_config.cors_origins()


def test_authentication_cache_headers(
    development_config,
):

    headers = (
        development_config.authentication_response_headers()
    )

    assert headers == {
        "Cache-Control": "no-store",
        "Pragma": "no-cache",
    }

    assert AUTH_CACHE_CONTROL == "no-store"


def test_cache_headers_are_independent(
    development_config,
):

    headers = (
        development_config.authentication_response_headers()
    )

    headers["Cache-Control"] = "public"

    assert (
        development_config.authentication_response_headers()[
            "Cache-Control"
        ]
        == "no-store"
    )


# ==========================================
# ENVIRONMENT LOADING
# ==========================================

def test_load_from_process_environment(monkeypatch):

    monkeypatch.setenv(
        ENVIRONMENT_VARIABLE,
        PRODUCTION,
    )

    monkeypatch.setenv(
        TRUSTED_ORIGINS_VARIABLE,
        "https://soc.example.com",
    )

    config = load_http_auth_config()

    assert config.environment == PRODUCTION

    assert config.secure_cookies is True


def test_explicit_mapping_ignores_process_environment(
    monkeypatch,
):

    monkeypatch.setenv(
        ENVIRONMENT_VARIABLE,
        PRODUCTION,
    )

    monkeypatch.setenv(
        TRUSTED_ORIGINS_VARIABLE,
        "*",
    )

    config = load_http_auth_config({})

    assert config.environment == DEVELOPMENT


def test_environment_changes_do_not_modify_existing_config(
    monkeypatch,
):

    monkeypatch.setenv(
        ENVIRONMENT_VARIABLE,
        DEVELOPMENT,
    )

    monkeypatch.delenv(
        TRUSTED_ORIGINS_VARIABLE,
        raising=False,
    )

    first = load_http_auth_config()

    monkeypatch.setenv(
        ENVIRONMENT_VARIABLE,
        PRODUCTION,
    )

    monkeypatch.setenv(
        TRUSTED_ORIGINS_VARIABLE,
        "https://soc.example.com",
    )

    second = load_http_auth_config()

    assert first.secure_cookies is False

    assert second.secure_cookies is True


def test_configuration_loader_does_not_modify_input():

    source = {
        ENVIRONMENT_VARIABLE: DEVELOPMENT,
        TRUSTED_ORIGINS_VARIABLE:
            "http://localhost:5173",
    }

    original = source.copy()

    load_http_auth_config(source)

    assert source == original


# ==========================================
# SAFE CONFIGURATION INSPECTION
# ==========================================

def test_public_configuration(production_config):

    result = get_http_auth_configuration(
        production_config
    )

    assert result["environment"] == PRODUCTION

    assert result["secure_cookies"] is True

    assert result["session_cookie_httponly"] is True

    assert result["csrf_cookie_httponly"] is False

    assert result["cookie_host_only"] is True

    assert result["cookie_max_age_seconds"] == 28800

    assert result["session_idle_timeout_seconds"] == 1800

    assert result["authentication_cache_control"] == (
        "no-store"
    )


@pytest.mark.parametrize(
    "invalid_config",
    [None, {}, [], "development", 123, True],
)
def test_invalid_public_configuration_rejected(
    invalid_config,
):

    with pytest.raises(HttpConfigurationError):

        get_http_auth_configuration(invalid_config)


def test_invalid_configuration_error_does_not_echo_input():

    sensitive_value = (
        "https://user:synthetic-secret@example.com"
    )

    with pytest.raises(HttpConfigurationError) as error:

        load_http_auth_config({
            TRUSTED_ORIGINS_VARIABLE: sensitive_value,
        })

    assert sensitive_value not in str(error.value)

    assert "synthetic-secret" not in str(error.value)


def test_invalid_environment_error_does_not_echo_input():

    with pytest.raises(HttpConfigurationError) as error:

        load_http_auth_config({
            ENVIRONMENT_VARIABLE: "synthetic-secret",
        })

    assert "synthetic-secret" not in str(error.value)


def test_configuration_loading_produces_no_console_output(
    capsys,
):

    config = load_http_auth_config({})

    get_http_auth_configuration(config)

    captured = capsys.readouterr()

    assert captured.out == ""

    assert captured.err == ""
