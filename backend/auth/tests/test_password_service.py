
import base64
import json

import pytest

from argon2 import PasswordHasher, extract_parameters

from argon2.exceptions import (
    HashingError,
    VerificationError,
)

from argon2.low_level import Type

from backend.auth import password_service

from backend.auth.password_policy import (
    PasswordPolicyError,
)

from backend.auth.password_service import (
    InvalidPasswordHashError,
    PasswordServiceError,
    get_hashing_configuration,
    hash_password,
    validate_encoded_hash,
    verify_password,
    needs_rehash,
)


TEST_PASSWORD = "Synthetic Mini SOC Password"


# ==========================================
# SHARED TEST FIXTURES
# ==========================================

@pytest.fixture(scope="module")
def valid_hash():
    return hash_password(TEST_PASSWORD)


@pytest.fixture(scope="module")
def legacy_hash():

    legacy_hasher = PasswordHasher(
        time_cost=2,
        memory_cost=19456,
        parallelism=1,
        hash_len=32,
        salt_len=16,
        type=Type.ID,
    )

    return legacy_hasher.hash(TEST_PASSWORD)


def encode_component(data: bytes) -> str:

    return (
        base64.b64encode(data)
        .decode("ascii")
        .rstrip("=")
    )


# ==========================================
# CONFIGURATION TESTS
# ==========================================

def test_hashing_configuration():

    assert get_hashing_configuration() == {
        "algorithm": "argon2id",
        "version": 19,
        "memory_cost": 65536,
        "time_cost": 3,
        "parallelism": 4,
        "salt_length": 16,
        "hash_length": 32,
        "max_encoded_hash_length": 512,
    }


def test_configuration_is_json_serializable():

    assert isinstance(
        json.dumps(get_hashing_configuration()),
        str,
    )


def test_configuration_returns_independent_copy():

    configuration = get_hashing_configuration()

    configuration["memory_cost"] = 1

    assert (
        get_hashing_configuration()["memory_cost"]
        == 65536
    )


# ==========================================
# HASH GENERATION TESTS
# ==========================================

def test_argon2id_hash_generated(valid_hash):

    assert valid_hash.startswith("$argon2id$")


def test_plaintext_not_returned(valid_hash):

    assert TEST_PASSWORD not in valid_hash


def test_hash_parameters(valid_hash):

    parameters = extract_parameters(valid_hash)

    assert parameters.type == Type.ID
    assert parameters.version == 19
    assert parameters.memory_cost == 65536
    assert parameters.time_cost == 3
    assert parameters.parallelism == 4
    assert parameters.salt_len == 16
    assert parameters.hash_len == 32


def test_random_salts(valid_hash):

    second_hash = hash_password(TEST_PASSWORD)

    assert second_hash != valid_hash

    assert (
        second_hash.split("$")[4]
        != valid_hash.split("$")[4]
    )


def test_second_salted_hash_verifies():

    encoded = hash_password(TEST_PASSWORD)

    assert verify_password(
        TEST_PASSWORD,
        encoded,
    )


@pytest.mark.parametrize(
    "password",
    [
        "a" * 15,
        "a" * 128,
        "  Synthetic test password  ",
        "Unicode-password-\u0928\u092e\u0938\u094d\u0924\u0947",
        "\U0001f512" * 128,
    ],
)
def test_valid_password_round_trip(password):

    encoded = hash_password(password)

    assert verify_password(password, encoded)


@pytest.mark.parametrize(
    "password",
    [
        None,
        "",
        "short",
        "a" * 129,
        " " * 15,
        "SyntheticPassword\x00",
        "SyntheticPassword\ud800",
    ],
)
def test_invalid_new_password_rejected(password):

    with pytest.raises(PasswordPolicyError):

        hash_password(password)


# ==========================================
# VERIFICATION TESTS
# ==========================================

def test_correct_password(valid_hash):

    assert verify_password(
        TEST_PASSWORD,
        valid_hash,
    ) is True


@pytest.mark.parametrize(
    "password",
    [
        "Incorrect synthetic password",
        TEST_PASSWORD.lower(),
        TEST_PASSWORD.upper(),
        TEST_PASSWORD + " ",
        " " + TEST_PASSWORD,
    ],
)
def test_incorrect_password(
    valid_hash,
    password,
):

    assert verify_password(
        password,
        valid_hash,
    ) is False


@pytest.mark.parametrize(
    "password",
    [
        None,
        123,
        b"password",
        "",
        "a" * 129,
        "password\x00",
        "password\ud800",
    ],
)
def test_invalid_login_input(
    valid_hash,
    password,
):

    assert verify_password(
        password,
        valid_hash,
    ) is False


def test_whitespace_not_removed():

    password = "  Synthetic password  "

    encoded = hash_password(password)

    assert verify_password(password, encoded)

    assert not verify_password(
        password.strip(),
        encoded,
    )


def test_unicode_not_normalized():

    composed = "Synthetic-password-\u00e9"
    decomposed = "Synthetic-password-e\u0301"

    encoded = hash_password(composed)

    assert verify_password(composed, encoded)

    assert not verify_password(
        decomposed,
        encoded,
    )


def test_legacy_short_password_can_verify():

    legacy_hasher = PasswordHasher(
        time_cost=2,
        memory_cost=19456,
        parallelism=1,
        type=Type.ID,
    )

    encoded = legacy_hasher.hash("legacy")

    assert verify_password(
        "legacy",
        encoded,
    )


# ==========================================
# ENCODED HASH VALIDATION
# ==========================================

def test_valid_encoded_hash(valid_hash):

    assert (
        validate_encoded_hash(valid_hash)
        == valid_hash
    )


@pytest.mark.parametrize(
    "encoded",
    [
        None,
        123,
        b"hash",
        "",
        "plaintext-password",
        "$argon2id$placeholder",
        "$2b$12$invalidbcrypt",
        "x" * 513,
    ],
)
def test_invalid_hash_rejected(encoded):

    with pytest.raises(
        InvalidPasswordHashError
    ):

        validate_encoded_hash(encoded)


@pytest.mark.parametrize(
    "encoded",
    [
        None,
        "",
        "plaintext",
        "$argon2id$invalid",
        "x" * 513,
    ],
)
def test_invalid_hash_verification(encoded):

    assert verify_password(
        TEST_PASSWORD,
        encoded,
    ) is False


@pytest.mark.parametrize(
    "old,new",
    [
        ("argon2id", "argon2i"),
        ("argon2id", "argon2d"),
        ("v=19", "v=16"),
        ("v=19", "v=019"),
        ("m=65536", "m=0"),
        ("m=65536", "m=8191"),
        ("m=65536", "m=65537"),
        ("m=65536", "m=999999999"),
        ("m=65536", "m=065536"),
        ("t=3", "t=0"),
        ("t=3", "t=4"),
        ("t=3", "t=999999999"),
        ("p=4", "p=0"),
        ("p=4", "p=5"),
        ("p=4", "p=999999999"),
    ],
)
def test_unsafe_hash_parameters_rejected(
    valid_hash,
    old,
    new,
):

    malformed = valid_hash.replace(
        old,
        new,
        1,
    )

    with pytest.raises(
        InvalidPasswordHashError
    ):

        validate_encoded_hash(malformed)


@pytest.mark.parametrize(
    "suffix",
    [
        " ",
        "\n",
        "\x00",
        "$extra",
        "=",
    ],
)
def test_invalid_hash_suffix(
    valid_hash,
    suffix,
):

    with pytest.raises(
        InvalidPasswordHashError
    ):

        validate_encoded_hash(
            valid_hash + suffix
        )


@pytest.mark.parametrize(
    "component_index,size",
    [
        (4, 15),
        (4, 33),
        (5, 15),
        (5, 65),
    ],
)
def test_invalid_component_lengths(
    valid_hash,
    component_index,
    size,
):

    components = valid_hash.split("$")

    components[component_index] = (
        encode_component(b"x" * size)
    )

    malformed = "$".join(components)

    with pytest.raises(
        InvalidPasswordHashError
    ):

        validate_encoded_hash(malformed)


def test_invalid_base64_character(valid_hash):

    components = valid_hash.split("$")

    components[4] = "invalid-base64!"

    with pytest.raises(
        InvalidPasswordHashError
    ):

        validate_encoded_hash(
            "$".join(components)
        )


def test_noncanonical_base64_rejected(
    valid_hash,
):

    components = valid_hash.split("$")

    # Sixteen zero bytes have a canonical
    # Base64 representation ending in A.
    # Changing the unused padding bits to B
    # must be rejected.

    components[4] = "A" * 21 + "B"

    with pytest.raises(
        InvalidPasswordHashError
    ):

        validate_encoded_hash(
            "$".join(components)
        )


def test_invalid_base64_length(valid_hash):

    components = valid_hash.split("$")

    components[4] = "A"

    with pytest.raises(
        InvalidPasswordHashError
    ):

        validate_encoded_hash(
            "$".join(components)
        )


def test_unsafe_hash_never_reaches_verifier(
    valid_hash,
    monkeypatch,
):

    class ForbiddenHasher:

        def verify(self, *args, **kwargs):

            pytest.fail(
                "Unsafe hash reached verifier."
            )

    monkeypatch.setattr(
        password_service,
        "_PASSWORD_HASHER",
        ForbiddenHasher(),
    )

    malformed = valid_hash.replace(
        "m=65536",
        "m=999999999",
        1,
    )

    assert not verify_password(
        TEST_PASSWORD,
        malformed,
    )


# ==========================================
# REHASH DETECTION
# ==========================================

def test_current_hash_does_not_need_rehash(
    valid_hash,
):

    assert needs_rehash(valid_hash) is False


def test_legacy_hash_needs_rehash(
    legacy_hash,
):

    assert needs_rehash(legacy_hash) is True


def test_legacy_hash_remains_verifiable(
    legacy_hash,
):

    assert verify_password(
        TEST_PASSWORD,
        legacy_hash,
    )


def test_rehash_invalid_hash_rejected():

    with pytest.raises(
        InvalidPasswordHashError
    ):

        needs_rehash("invalid")


def test_rehash_upgrades_configuration(
    legacy_hash,
):

    assert verify_password(
        TEST_PASSWORD,
        legacy_hash,
    )

    upgraded_hash = hash_password(
        TEST_PASSWORD
    )

    assert not needs_rehash(upgraded_hash)

    assert verify_password(
        TEST_PASSWORD,
        upgraded_hash,
    )


# ==========================================
# OPERATIONAL ERROR HANDLING
# ==========================================

def test_hashing_failure_is_safe(
    monkeypatch,
):

    class FailingHasher:

        def hash(self, password):

            raise HashingError(
                "Sensitive internal hashing error"
            )

    monkeypatch.setattr(
        password_service,
        "_PASSWORD_HASHER",
        FailingHasher(),
    )

    with pytest.raises(
        PasswordServiceError
    ) as error:

        hash_password(TEST_PASSWORD)

    assert str(error.value) == (
        "Password hashing failed."
    )


def test_verification_failure_is_safe(
    valid_hash,
    monkeypatch,
):

    class FailingHasher:

        def verify(self, *args, **kwargs):

            raise VerificationError(
                "Sensitive internal verification error"
            )

    monkeypatch.setattr(
        password_service,
        "_PASSWORD_HASHER",
        FailingHasher(),
    )

    with pytest.raises(
        PasswordServiceError
    ) as error:

        verify_password(
            TEST_PASSWORD,
            valid_hash,
        )

    assert str(error.value) == (
        "Password verification failed."
    )


def test_generated_invalid_hash_is_rejected(
    monkeypatch,
):

    class InvalidHasher:

        def hash(self, password):

            return "invalid-generated-hash"

    monkeypatch.setattr(
        password_service,
        "_PASSWORD_HASHER",
        InvalidHasher(),
    )

    with pytest.raises(
        PasswordServiceError
    ):

        hash_password(TEST_PASSWORD)


def test_invalid_hash_error_does_not_expose_hash():

    sensitive_hash = (
        "SyntheticSensitiveInvalidHash"
    )

    with pytest.raises(
        InvalidPasswordHashError
    ) as error:

        validate_encoded_hash(
            sensitive_hash
        )

    assert sensitive_hash not in str(
        error.value
    )


def test_service_does_not_print_credentials(
    valid_hash,
    capsys,
):

    verify_password(
        TEST_PASSWORD,
        valid_hash,
    )

    captured = capsys.readouterr()

    assert captured.out == ""
    assert captured.err == ""
