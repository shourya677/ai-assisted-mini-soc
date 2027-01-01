
"""
Security regression tests for authentication tokens.

All tokens are synthetic and generated locally.
No production database is accessed.
"""

import base64
import hashlib

from dataclasses import FrozenInstanceError

import pytest

from backend.auth import token_service

from backend.auth.token_service import (
    TOKEN_BYTES,
    TOKEN_ENTROPY_BITS,
    TOKEN_LENGTH,
    TOKEN_HASH_LENGTH,
    InvalidTokenError,
    TokenPair,
    get_token_configuration,
    generate_token,
    validate_token,
    validate_token_hash,
    hash_token,
    verify_token,
    generate_token_pair,
)


# ==========================================
# CONFIGURATION
# ==========================================

def test_token_entropy():

    assert TOKEN_ENTROPY_BITS == 256


def test_random_byte_length():

    assert TOKEN_BYTES == 32


def test_encoded_token_length():

    assert TOKEN_LENGTH == 43


def test_digest_length():

    assert TOKEN_HASH_LENGTH == 64


def test_token_configuration():

    assert get_token_configuration() == {
        "entropy_bits": 256,
        "random_bytes": 32,
        "token_length": 43,
        "encoding": "base64url",
        "hash_algorithm": "sha256",
        "hash_length": 64,
    }


def test_configuration_is_independent():

    config = get_token_configuration()

    config["entropy_bits"] = 0

    assert (
        get_token_configuration()["entropy_bits"]
        == 256
    )


# ==========================================
# TOKEN GENERATION
# ==========================================

def test_generated_token_is_string():

    assert isinstance(
        generate_token(),
        str,
    )


def test_generated_token_length():

    assert len(generate_token()) == 43


def test_generated_token_decodes_to_32_bytes():

    token = generate_token()

    decoded = base64.urlsafe_b64decode(
        token + "="
    )

    assert len(decoded) == 32


def test_generated_token_has_no_padding():

    assert "=" not in generate_token()


def test_generated_token_is_valid():

    token = generate_token()

    assert validate_token(token) == token


def test_token_generation_uses_secrets(
    monkeypatch,
):

    calls = []

    expected = "A" * 43

    def synthetic_generator(size):

        calls.append(size)

        return expected

    monkeypatch.setattr(
        token_service.secrets,
        "token_urlsafe",
        synthetic_generator,
    )

    assert generate_token() == expected

    assert calls == [32]


def test_generated_tokens_are_distinct():

    tokens = {
        generate_token()
        for _ in range(1000)
    }

    assert len(tokens) == 1000


def test_generated_digests_are_distinct():

    hashes = {
        hash_token(generate_token())
        for _ in range(1000)
    }

    assert len(hashes) == 1000


# ==========================================
# VALID TOKEN INPUT
# ==========================================

@pytest.mark.parametrize(
    "raw_bytes",
    [
        bytes(32),
        bytes([255]) * 32,
        bytes(range(32)),
        bytes([128]) * 32,
        bytes([42]) * 32,
    ],
)
def test_canonical_tokens_accepted(
    raw_bytes,
):

    token = (
        base64.urlsafe_b64encode(raw_bytes)
        .decode("ascii")
        .rstrip("=")
    )

    assert validate_token(token) == token


# ==========================================
# INVALID TOKEN INPUT
# ==========================================

@pytest.mark.parametrize(
    "invalid",
    [
        None,
        True,
        False,
        123,
        1.5,
        b"A" * 43,
        [],
        {},
        "",
        "A",
        "A" * 42,
        "A" * 44,
        "A" * 1000,
        "A" * 42 + "=",
        "A" * 42 + "+",
        "A" * 42 + "/",
        "A" * 42 + "!",
        "A" * 42 + " ",
        "A" * 42 + "\n",
        "A" * 42 + "\r",
        "A" * 42 + "\t",
        "A" * 42 + "\x00",
        "A" * 42 + "\u00e9",
    ],
)
def test_invalid_tokens_rejected(invalid):

    with pytest.raises(InvalidTokenError):

        validate_token(invalid)


@pytest.mark.parametrize(
    "suffix",
    ["B", "C", "D"],
)
def test_noncanonical_base64_rejected(
    suffix,
):

    token = "A" * 42 + suffix

    with pytest.raises(InvalidTokenError):

        validate_token(token)


def test_padded_token_rejected():

    with pytest.raises(InvalidTokenError):

        validate_token(
            generate_token() + "="
        )


def test_invalid_token_not_exposed_in_error():

    sensitive = (
        "synthetic-sensitive-token-value"
    )

    with pytest.raises(
        InvalidTokenError
    ) as error:

        validate_token(sensitive)

    assert sensitive not in str(error.value)


# ==========================================
# DIGEST VALIDATION
# ==========================================

@pytest.mark.parametrize(
    "valid_hash",
    [
        "0" * 64,
        "a" * 64,
        "f" * 64,
        "0123456789abcdef" * 4,
    ],
)
def test_valid_hashes_accepted(valid_hash):

    assert (
        validate_token_hash(valid_hash)
        == valid_hash
    )


@pytest.mark.parametrize(
    "invalid",
    [
        None,
        True,
        False,
        123,
        b"a" * 64,
        [],
        {},
        "",
        "a" * 63,
        "a" * 65,
        "A" * 64,
        "g" * 64,
        "a" * 63 + " ",
        "a" * 63 + "\x00",
        "a" * 63 + "\n",
        "a" * 63 + "\u00e9",
    ],
)
def test_invalid_hashes_rejected(invalid):

    with pytest.raises(InvalidTokenError):

        validate_token_hash(invalid)


# ==========================================
# TOKEN HASHING
# ==========================================

def test_hash_matches_sha256():

    token = generate_token()

    expected = hashlib.sha256(
        token.encode("ascii")
    ).hexdigest()

    assert hash_token(token) == expected


def test_hash_is_deterministic():

    token = generate_token()

    assert hash_token(token) == hash_token(token)


def test_hash_has_expected_length():

    assert len(
        hash_token(generate_token())
    ) == 64


def test_hash_is_lowercase():

    digest = hash_token(generate_token())

    assert digest == digest.lower()


def test_hash_does_not_contain_raw_token():

    token = generate_token()

    assert token not in hash_token(token)


def test_invalid_token_cannot_be_hashed():

    with pytest.raises(InvalidTokenError):

        hash_token("invalid-token")


# ==========================================
# TOKEN VERIFICATION
# ==========================================

def test_correct_token_verifies():

    token = generate_token()

    assert verify_token(
        token,
        hash_token(token),
    )


def test_different_token_rejected():

    first = generate_token()

    second = generate_token()

    assert not verify_token(
        second,
        hash_token(first),
    )


def test_valid_token_wrong_digest_rejected():

    token = generate_token()

    digest = hash_token(token)

    replacement = (
        "0" if digest[0] != "0" else "1"
    )

    modified = replacement + digest[1:]

    assert not verify_token(
        token,
        modified,
    )


@pytest.mark.parametrize(
    "invalid",
    [
        None,
        123,
        True,
        "",
        "invalid",
        "A" * 44,
        b"A" * 43,
    ],
)
def test_verification_rejects_invalid_tokens(
    invalid,
):

    digest = hash_token(generate_token())

    assert not verify_token(
        invalid,
        digest,
    )


@pytest.mark.parametrize(
    "invalid",
    [
        None,
        123,
        "",
        "a" * 63,
        "A" * 64,
        "g" * 64,
    ],
)
def test_verification_rejects_invalid_digests(
    invalid,
):

    assert not verify_token(
        generate_token(),
        invalid,
    )


def test_verification_uses_compare_digest(
    monkeypatch,
):

    token = generate_token()

    digest = hash_token(token)

    original = (
        token_service.hmac.compare_digest
    )

    calls = []

    def tracked_compare(first, second):

        calls.append((first, second))

        return original(first, second)

    monkeypatch.setattr(
        token_service.hmac,
        "compare_digest",
        tracked_compare,
    )

    assert verify_token(token, digest)

    assert (digest, digest) in calls


# ==========================================
# TOKEN PAIR
# ==========================================

def test_generated_pair_type():

    assert isinstance(
        generate_token_pair(),
        TokenPair,
    )


def test_pair_contains_valid_token():

    pair = generate_token_pair()

    assert (
        validate_token(pair.token)
        == pair.token
    )


def test_pair_contains_valid_digest():

    pair = generate_token_pair()

    assert (
        validate_token_hash(pair.token_hash)
        == pair.token_hash
    )


def test_pair_digest_matches_token():

    pair = generate_token_pair()

    assert (
        hash_token(pair.token)
        == pair.token_hash
    )


def test_pair_verifies():

    pair = generate_token_pair()

    assert verify_token(
        pair.token,
        pair.token_hash,
    )


def test_pair_is_immutable():

    pair = generate_token_pair()

    with pytest.raises(FrozenInstanceError):

        pair.token = "replacement"


def test_pair_repr_hides_token():

    pair = generate_token_pair()

    assert pair.token not in repr(pair)


def test_pair_repr_hides_digest():

    pair = generate_token_pair()

    assert pair.token_hash not in repr(pair)


def test_independent_pairs():

    first = generate_token_pair()

    second = generate_token_pair()

    assert first.token != second.token

    assert first.token_hash != second.token_hash


def test_pairs_cannot_verify_each_other():

    first = generate_token_pair()

    second = generate_token_pair()

    assert not verify_token(
        first.token,
        second.token_hash,
    )

    assert not verify_token(
        second.token,
        first.token_hash,
    )


def test_token_generation_does_not_print(
    capsys,
):

    pair = generate_token_pair()

    verify_token(
        pair.token,
        pair.token_hash,
    )

    captured = capsys.readouterr()

    assert captured.out == ""

    assert captured.err == ""
