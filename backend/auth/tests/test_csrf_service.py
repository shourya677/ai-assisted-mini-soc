
"""
Permanent CSRF security tests for AI-Assisted Mini SOC.

Covers:
- HTTP method classification
- Origin validation and normalization
- Trusted origin configuration
- Login CSRF protection
- Session-bound CSRF verification
- Session lifecycle integration
- Sensitive data protection
- Database and session integrity

All databases and credentials are synthetic.
"""

import sqlite3
import tempfile

from contextlib import closing
from pathlib import Path

import pytest

from backend.auth import (
    authentication_service as auth,
    csrf_service as csrf,
    password_service,
    session_repository,
    user_repository,
)

from backend.auth.csrf_service import (
    CsrfProtectionError,
)

from backend.auth.token_service import (
    generate_token,
)

from backend.database.auth_migration import (
    initialize_auth_schema,
)


# ==========================================
# TEST CONFIGURATION
# ==========================================

PASSWORD = "Synthetic CSRF integration password"

ORIGIN = "http://localhost:5173"

PRODUCTION_ORIGIN = "https://soc.example.com"

TRUSTED = frozenset({
    ORIGIN,
    PRODUCTION_ORIGIN,
})

NOW = 1800000000

GENERIC_ERROR = "Request security validation failed."


# ==========================================
# FIXTURES
# ==========================================

@pytest.fixture(scope="module")
def password_hash():

    return password_service.hash_password(
        PASSWORD
    )


@pytest.fixture
def database():

    with tempfile.TemporaryDirectory() as directory:

        root = Path(directory)

        path = root / "csrf.db"

        path.touch()

        initialize_auth_schema(path)

        yield path

    assert not root.exists()


@pytest.fixture
def clock(monkeypatch):

    state = {"now": NOW}

    monkeypatch.setattr(
        session_repository,
        "_current_timestamp",
        lambda: state["now"],
    )

    return state


@pytest.fixture
def user(database, password_hash):

    return user_repository.create_user(
        "csrfanalyst",
        password_hash,
        db_path=database,
        role="ANALYST",
    )


@pytest.fixture
def issued(database, user, clock):

    return auth.login(
        "csrfanalyst",
        PASSWORD,
        db_path=database,
    )


@pytest.fixture
def identity(database, issued):

    result = auth.authenticate(
        issued.session_token,
        db_path=database,
    )

    assert result is not None

    return result


# ==========================================
# HELPERS
# ==========================================

def enforce(
    identity,
    token,
    *,
    method="POST",
    origin=ORIGIN,
    trusted_origins=TRUSTED,
):

    return csrf.enforce_session_csrf(
        method,
        origin=origin,
        csrf_token=token,
        identity=identity,
        trusted_origins=trusted_origins,
    )


def reject(callback):

    with pytest.raises(CsrfProtectionError) as error:

        callback()

    assert str(error.value) == GENERIC_ERROR


def session_snapshot(database):

    with closing(
        sqlite3.connect(database)
    ) as connection:

        return connection.execute(
            """
            SELECT *
            FROM auth_sessions
            ORDER BY id
            """
        ).fetchall()


# ==========================================
# SECURITY CONFIGURATION
# ==========================================

def test_csrf_configuration():

    assert csrf.get_csrf_configuration() == {
        "enabled": True,
        "header_name": "X-CSRF-Token",
        "safe_methods": [
            "GET",
            "HEAD",
            "OPTIONS",
        ],
        "session_bound": True,
        "origin_validation": True,
        "require_origin_for_unsafe_methods": True,
        "login_origin_validation": True,
        "token_storage": "sha256",
        "refresh_session_activity": False,
        "max_trusted_origins": 32,
    }


def test_configuration_returns_independent_values():

    configuration = csrf.get_csrf_configuration()

    configuration["safe_methods"].append("POST")

    assert "POST" not in (
        csrf.get_csrf_configuration()["safe_methods"]
    )


# ==========================================
# HTTP METHOD CLASSIFICATION
# ==========================================

@pytest.mark.parametrize(
    "method",
    [
        "GET",
        "HEAD",
        "OPTIONS",
        "get",
        "head",
        "options",
        "Get",
    ],
)
def test_safe_http_methods(method):

    assert not csrf.requires_csrf_protection(
        method
    )


@pytest.mark.parametrize(
    "method",
    [
        "POST",
        "PUT",
        "PATCH",
        "DELETE",
        "TRACE",
        "CONNECT",
        "CUSTOM",
        "PROPFIND",
        "COPY",
        "MOVE",
        "LOCK",
        "UNLOCK",
        "post",
        "patch",
        "A" * 32,
    ],
)
def test_unsafe_http_methods(method):

    assert csrf.requires_csrf_protection(
        method
    )


@pytest.mark.parametrize(
    "method",
    [
        None,
        "",
        " POST",
        "POST ",
        "POST\n",
        "POST\r",
        "POST\t",
        "P0ST",
        "POST/GET",
        "GET,POST",
        "GET POST",
        "POST\x00",
        "A" * 33,
        "PÖST",
        123,
        True,
        [],
        {},
    ],
)
def test_invalid_http_methods(method):

    reject(
        lambda: csrf.requires_csrf_protection(
            method
        )
    )


@pytest.mark.parametrize(
    "method,expected",
    [
        ("post", "POST"),
        ("Get", "GET"),
        ("patch", "PATCH"),
        ("OPTIONS", "OPTIONS"),
    ],
)
def test_method_normalization(method, expected):

    assert csrf.normalize_http_method(
        method
    ) == expected


# ==========================================
# VALID ORIGIN NORMALIZATION
# ==========================================

@pytest.mark.parametrize(
    "origin,expected",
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
            "http://localhost:80",
            "http://localhost",
        ),
        (
            "http://localhost",
            "http://localhost",
        ),
        (
            "http://LOCALHOST:5173",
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
            "https://[2001:0db8:0:0:0:0:0:1]",
            "https://[2001:db8::1]",
        ),
        (
            "https://[::1]:443",
            "https://[::1]",
        ),
        (
            "https://soc.example.com:8443",
            "https://soc.example.com:8443",
        ),
        (
            "http://soc-test.example.com",
            "http://soc-test.example.com",
        ),
        (
            "http://localhost:1",
            "http://localhost:1",
        ),
        (
            "http://localhost:65535",
            "http://localhost:65535",
        ),
    ],
)
def test_valid_origin_normalization(
    origin,
    expected,
):

    assert csrf.normalize_origin(
        origin
    ) == expected


# ==========================================
# INVALID ORIGIN REJECTION
# ==========================================

@pytest.mark.parametrize(
    "origin",
    [
        None,
        "",
        "null",
        "NULL",
        "*",
        123,
        True,
        [],
        {},
        "localhost",
        "//localhost",
        "http://",
        "https://",
        "ftp://localhost",
        "file://localhost",
        "javascript:alert(1)",
        "data:text/html,test",
        "http://localhost/",
        "http://localhost/path",
        "http://localhost?",
        "http://localhost?x=1",
        "http://localhost#",
        "http://localhost#fragment",
        "http://user@localhost",
        "http://user:password@localhost",
        "http://localhost:",
        "http://localhost:0",
        "http://localhost:-1",
        "http://localhost:65536",
        "http://localhost:abc",
        "http://localhost:80:90",
        "http://localhost: 80",
        " http://localhost",
        "http://localhost ",
        "http://localhost\n",
        "http://localhost\r",
        "http://local\thost",
        "http://localhost\x00",
        "http://localhost\x7f",
        "http://localhost\\evil.example",
        "http://localhost%2eexample.com",
        "http://localhost,http://evil.example",
        "http://localhost http://evil.example",
        "http://*.example.com",
        "http://-localhost",
        "http://localhost-",
        "http://local_host",
        "http://localhost.",
        "http://example..com",
        "http://127.1",
        "http://2130706433",
        "http://0177.0.0.1",
        "http://256.0.0.1",
        "http://[::1",
        "http://::1",
        "http://[::1]unexpected",
        "http://[::1]:",
        "http://[::1]:abc",
        "http://[fe80::1%25eth0]",
        "http://[v1.example]",
        "http://éxample.com",
        "http://" + "a" * 64 + ".com",
        "http://" + "a" * 513,
    ],
)
def test_invalid_origin_rejected(origin):

    with pytest.raises(
        ValueError,
        match="Invalid origin",
    ):

        csrf.normalize_origin(origin)


# ==========================================
# TRUSTED ORIGIN CONFIGURATION
# ==========================================

@pytest.mark.parametrize(
    "configuration",
    [
        None,
        "",
        "*",
        [],
        (),
        set(),
        frozenset(),
        {},
        True,
        123,
        ["*"],
        ["null"],
        [None],
        [123],
        [ORIGIN, "invalid"],
        [ORIGIN] * 33,
        ["https://*.example.com"],
    ],
)
def test_invalid_trusted_origin_configuration(
    configuration,
):

    with pytest.raises(
        ValueError,
        match="Invalid trusted origin configuration",
    ):

        csrf.validate_trusted_origins(
            configuration
        )


@pytest.mark.parametrize(
    "collection_type",
    [list, tuple, set, frozenset],
)
def test_supported_origin_collections(
    collection_type,
):

    configuration = collection_type([
        ORIGIN,
        PRODUCTION_ORIGIN,
    ])

    assert csrf.validate_trusted_origins(
        configuration
    ) == TRUSTED


def test_origin_configuration_deduplication():

    result = csrf.validate_trusted_origins([
        "https://soc.example.com",
        "HTTPS://SOC.EXAMPLE.COM:443",
    ])

    assert result == frozenset({
        "https://soc.example.com",
    })


def test_maximum_origin_configuration():

    origins = [
        f"https://soc{i}.example.com"
        for i in range(32)
    ]

    assert len(
        csrf.validate_trusted_origins(origins)
    ) == 32


def test_origin_configuration_is_immutable():

    result = csrf.validate_trusted_origins(
        TRUSTED
    )

    assert isinstance(result, frozenset)


# ==========================================
# EXACT TRUSTED ORIGIN MATCHING
# ==========================================

@pytest.mark.parametrize(
    "origin",
    [
        ORIGIN,
        "HTTP://LOCALHOST:5173",
        PRODUCTION_ORIGIN,
        "HTTPS://SOC.EXAMPLE.COM:443",
    ],
)
def test_trusted_origin_matching(origin):

    assert csrf.is_trusted_origin(
        origin,
        trusted_origins=TRUSTED,
    )


@pytest.mark.parametrize(
    "origin",
    [
        None,
        "",
        "null",
        "https://evil.example",
        "https://localhost:5173",
        "http://localhost:5174",
        "http://localhost",
        "http://127.0.0.1:5173",
        "http://[::1]:5173",
        "http://localhost.evil.example:5173",
        "http://evil-localhost:5173",
        "https://soc.example.com.evil.example",
        "https://evil.soc.example.com",
        "http://soc.example.com",
        "https://soc.example.com:8443",
        "https://soc.example.com/",
        "https://soc.example.com@evil.example",
        "https://evil.example@soc.example.com",
        "https://soc.example.com,https://evil.example",
    ],
)
def test_untrusted_origin_matching(origin):

    assert not csrf.is_trusted_origin(
        origin,
        trusted_origins=TRUSTED,
    )


def test_loopback_origins_require_explicit_entries():

    assert not csrf.is_trusted_origin(
        "http://127.0.0.1:5173",
        trusted_origins=[ORIGIN],
    )

    assert csrf.is_trusted_origin(
        "http://127.0.0.1:5173",
        trusted_origins=[
            ORIGIN,
            "http://127.0.0.1:5173",
        ],
    )


# ==========================================
# LOGIN ORIGIN PROTECTION
# ==========================================

@pytest.mark.parametrize(
    "origin",
    [
        ORIGIN,
        PRODUCTION_ORIGIN,
        "HTTPS://SOC.EXAMPLE.COM:443",
    ],
)
def test_login_accepts_trusted_origin(origin):

    assert csrf.enforce_login_origin(
        origin,
        trusted_origins=TRUSTED,
    ) is None


@pytest.mark.parametrize(
    "origin",
    [
        None,
        "",
        "null",
        "*",
        "https://evil.example",
        "http://localhost:5174",
        "http://localhost.evil.example:5173",
    ],
)
def test_login_rejects_untrusted_origin(origin):

    reject(
        lambda: csrf.enforce_login_origin(
            origin,
            trusted_origins=TRUSTED,
        )
    )


def test_login_rejects_invalid_configuration():

    with pytest.raises(ValueError):

        csrf.enforce_login_origin(
            ORIGIN,
            trusted_origins=["*"],
        )


# ==========================================
# SESSION-BOUND CSRF VERIFICATION
# ==========================================

@pytest.mark.parametrize(
    "method",
    [
        "POST",
        "PUT",
        "PATCH",
        "DELETE",
        "TRACE",
        "CONNECT",
        "CUSTOM",
    ],
)
def test_valid_csrf_token(
    identity,
    issued,
    method,
):

    assert enforce(
        identity,
        issued.csrf_token,
        method=method,
    ) is None


@pytest.mark.parametrize(
    "token",
    [
        None,
        "",
        "invalid",
        "A" * 42,
        "A" * 44,
        "!" * 43,
        "A" * 43 + "=",
        "A" * 42 + "\n",
        "A" * 42 + "\x00",
        "A" * 42 + "é",
        123,
        True,
        [],
        {},
    ],
)
def test_invalid_csrf_token(
    identity,
    token,
):

    reject(
        lambda: enforce(
            identity,
            token,
        )
    )


def test_unrelated_csrf_token(identity):

    reject(
        lambda: enforce(
            identity,
            generate_token(),
        )
    )


def test_cross_session_csrf_token(
    database,
    issued,
    identity,
):

    second = auth.login(
        "csrfanalyst",
        PASSWORD,
        db_path=database,
    )

    reject(
        lambda: enforce(
            identity,
            second.csrf_token,
        )
    )

    second_identity = auth.authenticate(
        second.session_token,
        db_path=database,
    )

    assert second_identity is not None

    reject(
        lambda: enforce(
            second_identity,
            issued.csrf_token,
        )
    )

    enforce(
        second_identity,
        second.csrf_token,
    )


def test_cross_user_csrf_token(
    database,
    identity,
    password_hash,
):

    user_repository.create_user(
        "seconduser",
        password_hash,
        db_path=database,
        role="VIEWER",
    )

    second = auth.login(
        "seconduser",
        PASSWORD,
        db_path=database,
    )

    reject(
        lambda: enforce(
            identity,
            second.csrf_token,
        )
    )


def test_session_token_is_not_csrf_token(
    identity,
    issued,
):

    reject(
        lambda: enforce(
            identity,
            issued.session_token,
        )
    )


def test_csrf_digest_is_not_raw_token(identity):

    reject(
        lambda: enforce(
            identity,
            identity.csrf_token_hash,
        )
    )


@pytest.mark.parametrize(
    "invalid_identity",
    [
        None,
        {},
        [],
        "identity",
        123,
        True,
    ],
)
def test_invalid_identity_rejected(
    issued,
    invalid_identity,
):

    reject(
        lambda: enforce(
            invalid_identity,
            issued.csrf_token,
        )
    )


@pytest.mark.parametrize(
    "origin",
    [
        None,
        "",
        "null",
        "https://evil.example",
        "http://localhost:5174",
        "http://localhost.evil.example:5173",
    ],
)
def test_valid_token_cannot_bypass_origin(
    identity,
    issued,
    origin,
):

    reject(
        lambda: enforce(
            identity,
            issued.csrf_token,
            origin=origin,
        )
    )


def test_trusted_origin_cannot_bypass_token(
    identity,
):

    reject(
        lambda: enforce(
            identity,
            None,
            origin=ORIGIN,
        )
    )


def test_invalid_configuration_fails_closed(
    identity,
    issued,
):

    with pytest.raises(ValueError):

        enforce(
            identity,
            issued.csrf_token,
            trusted_origins=["*"],
        )


# ==========================================
# SAFE METHOD BEHAVIOR
# ==========================================

@pytest.mark.parametrize(
    "method",
    ["GET", "HEAD", "OPTIONS"],
)
def test_safe_methods_do_not_require_csrf(
    method,
):

    assert enforce(
        None,
        None,
        method=method,
        origin=None,
    ) is None


def test_safe_methods_still_validate_configuration():

    with pytest.raises(ValueError):

        enforce(
            None,
            None,
            method="GET",
            origin=None,
            trusted_origins=[],
        )


# ==========================================
# SESSION LIFECYCLE INTEGRATION
# ==========================================

def test_revoked_session_rejected(
    database,
    issued,
):

    assert auth.logout(
        issued.session_token,
        db_path=database,
    )

    current_identity = auth.authenticate(
        issued.session_token,
        db_path=database,
    )

    assert current_identity is None

    reject(
        lambda: enforce(
            current_identity,
            issued.csrf_token,
        )
    )


def test_idle_expired_session_rejected(
    database,
    issued,
    clock,
):

    clock["now"] += 1800

    current_identity = auth.authenticate(
        issued.session_token,
        db_path=database,
    )

    assert current_identity is None

    reject(
        lambda: enforce(
            current_identity,
            issued.csrf_token,
        )
    )


def test_absolute_expired_session_rejected(
    database,
    issued,
    clock,
):

    for _ in range(28):

        clock["now"] += 1000

        assert auth.authenticate(
            issued.session_token,
            db_path=database,
            touch=True,
        ) is not None

    clock["now"] = NOW + 28800

    current_identity = auth.authenticate(
        issued.session_token,
        db_path=database,
    )

    assert current_identity is None

    reject(
        lambda: enforce(
            current_identity,
            issued.csrf_token,
        )
    )


def test_disabled_account_session_rejected(
    database,
    user,
    issued,
):

    user_repository.set_user_active(
        user["id"],
        False,
        db_path=database,
    )

    current_identity = auth.authenticate(
        issued.session_token,
        db_path=database,
    )

    assert current_identity is None

    reject(
        lambda: enforce(
            current_identity,
            issued.csrf_token,
        )
    )


def test_role_change_invalidates_old_csrf_session(
    database,
    user,
    issued,
):

    user_repository.update_user_role(
        user["id"],
        "ADMIN",
        db_path=database,
    )

    current_identity = auth.authenticate(
        issued.session_token,
        db_path=database,
    )

    assert current_identity is None

    reject(
        lambda: enforce(
            current_identity,
            issued.csrf_token,
        )
    )


def test_password_change_invalidates_csrf_session(
    database,
    user,
    issued,
):

    replacement_hash = password_service.hash_password(
        "Synthetic replacement CSRF password"
    )

    user_repository.update_password_hash(
        user["id"],
        replacement_hash,
        db_path=database,
    )

    current_identity = auth.authenticate(
        issued.session_token,
        db_path=database,
    )

    assert current_identity is None

    reject(
        lambda: enforce(
            current_identity,
            issued.csrf_token,
        )
    )


# ==========================================
# SESSION ACTIVITY PRESERVATION
# ==========================================

def test_successful_csrf_does_not_touch_session(
    database,
    issued,
    clock,
):

    clock["now"] += 100

    before = session_snapshot(database)

    current_identity = auth.authenticate(
        issued.session_token,
        db_path=database,
        touch=False,
    )

    enforce(
        current_identity,
        issued.csrf_token,
    )

    assert session_snapshot(database) == before


def test_failed_csrf_does_not_touch_session(
    database,
    issued,
    clock,
):

    clock["now"] += 100

    before = session_snapshot(database)

    current_identity = auth.authenticate(
        issued.session_token,
        db_path=database,
        touch=False,
    )

    reject(
        lambda: enforce(
            current_identity,
            "invalid",
        )
    )

    assert session_snapshot(database) == before


def test_invalid_origin_does_not_touch_session(
    database,
    issued,
    identity,
):

    before = session_snapshot(database)

    reject(
        lambda: enforce(
            identity,
            issued.csrf_token,
            origin="https://evil.example",
        )
    )

    assert session_snapshot(database) == before


def test_repeated_valid_csrf_does_not_rotate_token(
    database,
    issued,
    identity,
):

    before = session_snapshot(database)

    for _ in range(5):

        enforce(
            identity,
            issued.csrf_token,
        )

    assert session_snapshot(database) == before


# ==========================================
# SECURITY FAILURE ORDERING
# ==========================================

def test_invalid_origin_skips_token_verification(
    identity,
    issued,
    monkeypatch,
):

    def unexpected_verification(*args, **kwargs):

        pytest.fail(
            "Untrusted origin reached token verification."
        )

    monkeypatch.setattr(
        csrf,
        "verify_session_csrf",
        unexpected_verification,
    )

    reject(
        lambda: enforce(
            identity,
            issued.csrf_token,
            origin="https://evil.example",
        )
    )


def test_missing_identity_skips_token_verification(
    issued,
    monkeypatch,
):

    def unexpected_verification(*args, **kwargs):

        pytest.fail(
            "Missing identity reached token verification."
        )

    monkeypatch.setattr(
        csrf,
        "verify_session_csrf",
        unexpected_verification,
    )

    reject(
        lambda: enforce(
            None,
            issued.csrf_token,
        )
    )


def test_safe_method_skips_token_verification(
    monkeypatch,
):

    def unexpected_verification(*args, **kwargs):

        pytest.fail(
            "Safe method reached token verification."
        )

    monkeypatch.setattr(
        csrf,
        "verify_session_csrf",
        unexpected_verification,
    )

    enforce(
        None,
        None,
        method="GET",
        origin=None,
    )


# ==========================================
# SENSITIVE DATA PROTECTION
# ==========================================

def test_csrf_error_excludes_sensitive_data(
    issued,
    identity,
):

    wrong_token = generate_token()

    with pytest.raises(CsrfProtectionError) as error:

        enforce(
            identity,
            wrong_token,
        )

    message = str(error.value)

    assert message == GENERIC_ERROR

    assert wrong_token not in message

    assert issued.session_token not in message

    assert issued.csrf_token not in message

    assert identity.csrf_token_hash not in message


def test_csrf_validation_does_not_print_tokens(
    issued,
    identity,
    capsys,
):

    enforce(
        identity,
        issued.csrf_token,
    )

    reject(
        lambda: enforce(
            identity,
            "invalid",
        )
    )

    captured = capsys.readouterr()

    assert captured.out == ""

    assert captured.err == ""


def test_invalid_origin_error_is_sanitized():

    invalid_origin = (
        "https://synthetic-user:synthetic-secret@localhost"
    )

    with pytest.raises(ValueError) as error:

        csrf.normalize_origin(
            invalid_origin
        )

    assert str(error.value) == "Invalid origin."

    assert "synthetic-secret" not in str(error.value)


def test_database_integrity_after_csrf_validation(
    database,
    issued,
    identity,
):

    enforce(
        identity,
        issued.csrf_token,
    )

    reject(
        lambda: enforce(
            identity,
            "invalid",
        )
    )

    with closing(
        sqlite3.connect(database)
    ) as connection:

        assert connection.execute(
            "PRAGMA integrity_check"
        ).fetchone()[0] == "ok"

        assert connection.execute(
            "PRAGMA foreign_key_check"
        ).fetchall() == []
