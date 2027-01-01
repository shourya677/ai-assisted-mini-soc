
import json

from dataclasses import FrozenInstanceError

import pytest

from backend.auth import password_policy

from backend.auth.password_policy import (
    MIN_PASSWORD_LENGTH,
    MAX_PASSWORD_LENGTH,
    MAX_PASSWORD_BYTES,
    PASSWORD_POLICY,
    PasswordPolicyError,
    get_password_policy,
    validate_new_password,
    validate_login_password,
)


# ==========================================
# POLICY CONFIGURATION
# ==========================================


def test_minimum_password_length():
    assert MIN_PASSWORD_LENGTH == 15


def test_maximum_password_length():
    assert MAX_PASSWORD_LENGTH == 128


def test_maximum_password_bytes():
    assert MAX_PASSWORD_BYTES == 512


def test_policy_is_immutable():
    with pytest.raises(FrozenInstanceError):
        PASSWORD_POLICY.min_length = 1


def test_public_policy():
    assert get_password_policy() == {
        "min_length": 15,
        "max_length": 128,
        "max_bytes": 512,
        "unicode_allowed": True,
        "spaces_allowed": True,
    }


def test_public_policy_is_json_serializable():
    result = json.dumps(get_password_policy())

    assert isinstance(result, str)


def test_public_policy_returns_independent_copy():
    first = get_password_policy()

    first["min_length"] = 1

    assert get_password_policy()["min_length"] == 15


# ==========================================
# VALID NEW PASSWORDS
# ==========================================


@pytest.mark.parametrize(
    "password",
    [
        "a" * 15,
        "a" * 128,
        "A" * 15,
        "1" * 15,
        "!" * 15,
        "Correct horse battery staple",
        "Mini SOC secure test password",
        "  leading and trailing spaces  ",
        "Password-without-numbers",
        "Unicode-password-\u0928\u092e\u0938\u094d\u0924\u0947",
        "\u5bc6" * 15,
        "\U0001f512" * 15,
        "\U0001f512" * 128,
        "Password\twith\ttabs",
    ],
)
def test_valid_new_passwords(password):
    assert validate_new_password(password) == password


# ==========================================
# INVALID PASSWORD TYPES
# ==========================================


@pytest.mark.parametrize(
    "password",
    [
        None,
        123456789012345,
        True,
        False,
        b"synthetic-password",
        [],
        {},
        15.5,
    ],
)
def test_invalid_new_password_types(password):
    with pytest.raises(PasswordPolicyError) as error:
        validate_new_password(password)

    assert error.value.code == "INVALID_TYPE"


# ==========================================
# PASSWORD LENGTH BOUNDARIES
# ==========================================


@pytest.mark.parametrize(
    "password",
    [
        "",
        "a",
        "a" * 8,
        "a" * 14,
    ],
)
def test_short_new_passwords(password):
    with pytest.raises(PasswordPolicyError) as error:
        validate_new_password(password)

    assert error.value.code == "PASSWORD_TOO_SHORT"


@pytest.mark.parametrize(
    "password",
    [
        "a" * 129,
        "a" * 1000,
        "\U0001f512" * 129,
    ],
)
def test_oversized_new_passwords(password):
    with pytest.raises(PasswordPolicyError) as error:
        validate_new_password(password)

    assert error.value.code == "PASSWORD_TOO_LONG"


def test_exact_minimum_boundary():
    password = "a" * 15

    assert validate_new_password(password) == password


def test_exact_maximum_boundary():
    password = "a" * 128

    assert validate_new_password(password) == password


def test_exact_utf8_byte_boundary():
    password = "\U0001f512" * 128

    assert len(password.encode("utf-8")) == 512

    assert validate_new_password(password) == password


def test_encoded_size_guard(monkeypatch):
    # Lower the byte limit temporarily to exercise
    # the independent encoded-size validation branch.

    monkeypatch.setattr(
        password_policy,
        "MAX_PASSWORD_BYTES",
        32,
    )

    password = "\U0001f512" * 15

    with pytest.raises(PasswordPolicyError) as error:
        validate_new_password(password)

    assert error.value.code == "PASSWORD_TOO_LARGE"


# ==========================================
# WHITESPACE AND CHARACTER VALIDATION
# ==========================================


@pytest.mark.parametrize(
    "password",
    [
        " " * 15,
        "\t" * 15,
        "\n" * 15,
        "\u00a0" * 15,
        " \t\n" * 5,
    ],
)
def test_whitespace_only_new_passwords(password):
    with pytest.raises(PasswordPolicyError) as error:
        validate_new_password(password)

    assert error.value.code == "PASSWORD_ONLY_WHITESPACE"


@pytest.mark.parametrize(
    "password",
    [
        "\x00" + "a" * 15,
        "a" * 15 + "\x00",
        "a" * 8 + "\x00" + "b" * 8,
    ],
)
def test_null_characters_rejected(password):
    with pytest.raises(PasswordPolicyError) as error:
        validate_new_password(password)

    assert error.value.code == "INVALID_CHARACTER"


@pytest.mark.parametrize(
    "password",
    [
        "a" * 15 + "\ud800",
        "a" * 15 + "\udfff",
    ],
)
def test_invalid_unicode_rejected(password):
    with pytest.raises(PasswordPolicyError) as error:
        validate_new_password(password)

    assert error.value.code == "INVALID_ENCODING"


def test_password_whitespace_preserved():
    password = "  Synthetic test password  "

    result = validate_new_password(password)

    assert result == password
    assert result.startswith("  ")
    assert result.endswith("  ")


def test_password_case_preserved():
    password = "MiXeD-CaSe-PaSsWoRd"

    assert validate_new_password(password) == password


def test_password_unicode_not_normalized():
    composed = "Synthetic-password-\u00e9"
    decomposed = "Synthetic-password-e\u0301"

    assert composed != decomposed

    assert validate_new_password(composed) == composed

    assert validate_new_password(decomposed) == decomposed


# ==========================================
# LOGIN PASSWORD VALIDATION
# ==========================================


@pytest.mark.parametrize(
    "password",
    [
        "a",
        "legacy",
        "a" * 14,
        "a" * 15,
        "a" * 128,
        " ",
        "  Legacy password  ",
        "\U0001f512" * 128,
    ],
)
def test_valid_login_passwords(password):
    assert validate_login_password(password) == password


@pytest.mark.parametrize(
    "password,expected_code",
    [
        (None, "INVALID_TYPE"),
        (123, "INVALID_TYPE"),
        (True, "INVALID_TYPE"),
        (b"password", "INVALID_TYPE"),
        ("", "PASSWORD_TOO_SHORT"),
        ("a" * 129, "PASSWORD_TOO_LONG"),
        ("password\x00", "INVALID_CHARACTER"),
        ("password\ud800", "INVALID_ENCODING"),
    ],
)
def test_invalid_login_passwords(
    password,
    expected_code,
):
    with pytest.raises(PasswordPolicyError) as error:
        validate_login_password(password)

    assert error.value.code == expected_code


def test_login_does_not_enforce_creation_minimum():
    password = "legacy-password"

    short_password = password[:8]

    assert (
        validate_login_password(short_password)
        == short_password
    )

    with pytest.raises(PasswordPolicyError):
        validate_new_password(short_password)


def test_login_encoded_size_guard(monkeypatch):
    monkeypatch.setattr(
        password_policy,
        "MAX_PASSWORD_BYTES",
        8,
    )

    with pytest.raises(PasswordPolicyError) as error:
        validate_login_password(
            "\U0001f512" * 3
        )

    assert error.value.code == "PASSWORD_TOO_LARGE"


# ==========================================
# SAFE ERROR PRESENTATION
# ==========================================


def test_password_not_in_error_message():
    password = "SensitiveSyntheticSecret" * 10

    with pytest.raises(PasswordPolicyError) as error:
        validate_new_password(password)

    assert password not in str(error.value)
    assert password not in repr(error.value)


def test_invalid_character_error_is_safe():
    password = "SyntheticSecretPassword\x00"

    with pytest.raises(PasswordPolicyError) as error:
        validate_new_password(password)

    assert "SyntheticSecretPassword" not in str(
        error.value
    )


def test_error_is_value_error():
    assert issubclass(
        PasswordPolicyError,
        ValueError,
    )


def test_error_contains_machine_readable_code():
    with pytest.raises(PasswordPolicyError) as error:
        validate_new_password("short")

    assert error.value.code == "PASSWORD_TOO_SHORT"


def test_validation_does_not_print_password(capsys):
    password = "Synthetic-Secret-Password"

    validate_new_password(password)
    validate_login_password(password)

    captured = capsys.readouterr()

    assert captured.out == ""
    assert captured.err == ""
