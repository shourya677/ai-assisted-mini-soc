
"""
Password service cryptographic concurrency integration tests.

All credentials are synthetic.

No live authentication database is accessed.
"""

import threading

from concurrent.futures import ThreadPoolExecutor

import pytest

from argon2.exceptions import (
    HashingError,
    VerificationError,
    VerifyMismatchError,
    InvalidHashError,
)

from backend.auth import (
    crypto_guard,
    password_service,
)

from backend.auth.crypto_guard import (
    CryptoCapacityError,
    CryptoConcurrencyGuard,
    crypto_operation,
)

from backend.auth.password_policy import (
    PasswordPolicyError,
)

from backend.auth.password_service import (
    PasswordServiceError,
    hash_password,
    verify_password,
    needs_rehash,
)


# ==========================================
# SYNTHETIC TEST CREDENTIALS
# ==========================================

PASSWORD = "Synthetic crypto integration password"

WRONG_PASSWORD = "Incorrect synthetic password"


# ==========================================
# FIXTURES
# ==========================================

@pytest.fixture(scope="module")
def encoded_hash():

    return hash_password(PASSWORD)


@pytest.fixture
def guard(monkeypatch):

    instance = CryptoConcurrencyGuard(
        max_concurrent=2,
        acquire_timeout=0,
    )

    monkeypatch.setattr(
        crypto_guard,
        "_DEFAULT_CRYPTO_GUARD",
        instance,
    )

    return instance


@pytest.fixture
def waiting_guard(monkeypatch):

    instance = CryptoConcurrencyGuard(
        max_concurrent=2,
        acquire_timeout=10,
    )

    monkeypatch.setattr(
        crypto_guard,
        "_DEFAULT_CRYPTO_GUARD",
        instance,
    )

    return instance


# ==========================================
# SHARED CAPACITY ENFORCEMENT
# ==========================================

def test_hashing_rejected_at_capacity(guard):

    with crypto_operation():

        with crypto_operation():

            with pytest.raises(CryptoCapacityError):

                hash_password(PASSWORD)


def test_verification_rejected_at_capacity(
    guard, encoded_hash,
):

    with crypto_operation():

        with crypto_operation():

            with pytest.raises(CryptoCapacityError):

                verify_password(
                    PASSWORD,
                    encoded_hash,
                )


def test_hashing_allowed_with_one_free_slot(guard):

    with crypto_operation():

        result = hash_password(PASSWORD)

    assert verify_password(PASSWORD, result)


def test_verification_allowed_with_one_free_slot(
    guard, encoded_hash,
):

    with crypto_operation():

        assert verify_password(
            PASSWORD,
            encoded_hash,
        )


def test_capacity_error_not_invalid_credentials(
    guard, encoded_hash,
):

    with crypto_operation():

        with crypto_operation():

            with pytest.raises(CryptoCapacityError):

                verify_password(
                    WRONG_PASSWORD,
                    encoded_hash,
                )


# ==========================================
# VALIDATION BEFORE CAPACITY ACQUISITION
# ==========================================

@pytest.mark.parametrize(
    "invalid_password",
    [
        None,
        "",
        "short",
        " " * 20,
        "A" * 129,
        "Synthetic password\x00",
    ],
)
def test_invalid_new_password_at_capacity(
    guard, invalid_password,
):

    with crypto_operation():

        with crypto_operation():

            with pytest.raises(PasswordPolicyError):

                hash_password(invalid_password)


@pytest.mark.parametrize(
    "invalid_password",
    [
        None,
        "",
        123,
        True,
        "A" * 129,
        "Synthetic password\x00",
    ],
)
def test_invalid_login_password_at_capacity(
    guard, encoded_hash, invalid_password,
):

    with crypto_operation():

        with crypto_operation():

            assert not verify_password(
                invalid_password,
                encoded_hash,
            )


@pytest.mark.parametrize(
    "invalid_hash",
    [
        None,
        "",
        "plaintext",
        "$argon2id$invalid",
        "A" * 513,
    ],
)
def test_invalid_hash_at_capacity(
    guard, invalid_hash,
):

    with crypto_operation():

        with crypto_operation():

            assert not verify_password(
                PASSWORD,
                invalid_hash,
            )


def test_rehash_inspection_at_capacity(
    guard, encoded_hash,
):

    with crypto_operation():

        with crypto_operation():

            assert not needs_rehash(encoded_hash)


# ==========================================
# REAL CONCURRENT ARGON2ID WORKLOAD
# ==========================================

def test_real_mixed_workload(
    waiting_guard,
    encoded_hash,
    monkeypatch,
):

    original_hasher = (
        password_service._PASSWORD_HASHER
    )

    lock = threading.Lock()

    release = threading.Event()

    two_active = threading.Event()

    state = {
        "active": 0,
        "peak": 0,
        "hash_calls": 0,
        "verify_calls": 0,
    }

    class InstrumentedHasher:

        def _execute(self, operation, callback, *args):

            with lock:

                state["active"] += 1

                state["peak"] = max(
                    state["peak"],
                    state["active"],
                )

                state[operation] += 1

                if state["active"] == 2:

                    two_active.set()

            try:

                assert release.wait(timeout=10)

                return callback(*args)

            finally:

                with lock:

                    state["active"] -= 1

        def hash(self, password):

            return self._execute(
                "hash_calls",
                original_hasher.hash,
                password,
            )

        def verify(self, stored_hash, password):

            return self._execute(
                "verify_calls",
                original_hasher.verify,
                stored_hash,
                password,
            )

    monkeypatch.setattr(
        password_service,
        "_PASSWORD_HASHER",
        InstrumentedHasher(),
    )

    with ThreadPoolExecutor(max_workers=6) as executor:

        futures = []

        for index in range(6):

            if index % 2 == 0:

                future = executor.submit(
                    hash_password,
                    PASSWORD,
                )

                futures.append(("hash", future))

            else:

                future = executor.submit(
                    verify_password,
                    PASSWORD,
                    encoded_hash,
                )

                futures.append(("verify", future))

        try:

            assert two_active.wait(timeout=5)

            with lock:

                assert state["active"] == 2

                assert state["peak"] == 2

        finally:

            release.set()

        results = [
            (operation, future.result(timeout=15))
            for operation, future in futures
        ]

    assert state["active"] == 0

    assert state["peak"] == 2

    assert state["hash_calls"] == 3

    assert state["verify_calls"] == 3

    generated_hashes = []

    for operation, result in results:

        if operation == "hash":

            assert isinstance(result, str)

            assert original_hasher.verify(
                result,
                PASSWORD,
            )

            generated_hashes.append(result)

        else:

            assert result is True

    assert len(set(generated_hashes)) == 3


def test_real_concurrent_wrong_passwords(
    waiting_guard,
    encoded_hash,
):

    with ThreadPoolExecutor(max_workers=4) as executor:

        futures = [
            executor.submit(
                verify_password,
                WRONG_PASSWORD,
                encoded_hash,
            )
            for _ in range(8)
        ]

        results = [
            future.result(timeout=15)
            for future in futures
        ]

    assert results == [False] * 8

    assert verify_password(
        PASSWORD,
        encoded_hash,
    )


# ==========================================
# HASHING FAILURE RECOVERY
# ==========================================

def test_hashing_error_releases_capacity(
    guard, monkeypatch,
):

    original_hasher = (
        password_service._PASSWORD_HASHER
    )

    class FailingHasher:

        def hash(self, password):

            raise HashingError(
                "Synthetic hashing failure."
            )

    monkeypatch.setattr(
        password_service,
        "_PASSWORD_HASHER",
        FailingHasher(),
    )

    with pytest.raises(
        PasswordServiceError,
        match="Password hashing failed.",
    ):

        hash_password(PASSWORD)

    monkeypatch.setattr(
        password_service,
        "_PASSWORD_HASHER",
        original_hasher,
    )

    with crypto_operation():

        result = hash_password(PASSWORD)

    assert verify_password(PASSWORD, result)


def test_unexpected_hashing_failure_releases_capacity(
    guard, monkeypatch,
):

    class FailingHasher:

        def hash(self, password):

            raise RuntimeError(
                "Synthetic unexpected failure."
            )

    monkeypatch.setattr(
        password_service,
        "_PASSWORD_HASHER",
        FailingHasher(),
    )

    with pytest.raises(RuntimeError):

        hash_password(PASSWORD)

    with crypto_operation():

        with crypto_operation():

            assert True


# ==========================================
# VERIFICATION FAILURE RECOVERY
# ==========================================

@pytest.mark.parametrize(
    "exception_type",
    [
        VerifyMismatchError,
        InvalidHashError,
    ],
)
def test_rejected_verification_releases_capacity(
    guard,
    encoded_hash,
    monkeypatch,
    exception_type,
):

    class FailingVerifier:

        def verify(self, stored_hash, password):

            raise exception_type(
                "Synthetic verification rejection."
            )

    monkeypatch.setattr(
        password_service,
        "_PASSWORD_HASHER",
        FailingVerifier(),
    )

    assert not verify_password(
        PASSWORD,
        encoded_hash,
    )

    with crypto_operation():

        with crypto_operation():

            assert True


def test_verification_error_releases_capacity(
    guard,
    encoded_hash,
    monkeypatch,
):

    original_hasher = (
        password_service._PASSWORD_HASHER
    )

    class FailingVerifier:

        def verify(self, stored_hash, password):

            raise VerificationError(
                "Synthetic operational failure."
            )

    monkeypatch.setattr(
        password_service,
        "_PASSWORD_HASHER",
        FailingVerifier(),
    )

    with pytest.raises(
        PasswordServiceError,
        match="Password verification failed.",
    ):

        verify_password(
            PASSWORD,
            encoded_hash,
        )

    monkeypatch.setattr(
        password_service,
        "_PASSWORD_HASHER",
        original_hasher,
    )

    with crypto_operation():

        assert verify_password(
            PASSWORD,
            encoded_hash,
        )


def test_unexpected_verification_failure_releases_capacity(
    guard,
    encoded_hash,
    monkeypatch,
):

    class FailingVerifier:

        def verify(self, stored_hash, password):

            raise RuntimeError(
                "Synthetic unexpected failure."
            )

    monkeypatch.setattr(
        password_service,
        "_PASSWORD_HASHER",
        FailingVerifier(),
    )

    with pytest.raises(RuntimeError):

        verify_password(
            PASSWORD,
            encoded_hash,
        )

    with crypto_operation():

        with crypto_operation():

            assert True


# ==========================================
# CAPACITY EXHAUSTION RECOVERY
# ==========================================

def test_repeated_capacity_rejections(
    guard,
    encoded_hash,
):

    with crypto_operation():

        with crypto_operation():

            for _ in range(20):

                with pytest.raises(CryptoCapacityError):

                    hash_password(PASSWORD)

                with pytest.raises(CryptoCapacityError):

                    verify_password(
                        PASSWORD,
                        encoded_hash,
                    )

    with crypto_operation():

        with crypto_operation():

            assert True

    assert verify_password(
        PASSWORD,
        encoded_hash,
    )


def test_concurrent_capacity_rejections(
    guard,
    encoded_hash,
):

    def worker(index):

        if index % 2 == 0:

            return hash_password(PASSWORD)

        return verify_password(
            PASSWORD,
            encoded_hash,
        )

    with ThreadPoolExecutor(max_workers=8) as executor:

        with crypto_operation():

            with crypto_operation():

                futures = [
                    executor.submit(worker, index)
                    for index in range(16)
                ]

                for future in futures:

                    with pytest.raises(CryptoCapacityError):

                        future.result(timeout=5)

    assert verify_password(
        PASSWORD,
        encoded_hash,
    )

    result = hash_password(PASSWORD)

    assert verify_password(PASSWORD, result)


def test_waiting_verification_recovers(
    waiting_guard,
    encoded_hash,
):

    started = threading.Event()

    def worker():

        started.set()

        return verify_password(
            PASSWORD,
            encoded_hash,
        )

    with ThreadPoolExecutor(max_workers=1) as executor:

        with crypto_operation():

            with crypto_operation():

                future = executor.submit(worker)

                assert started.wait(timeout=5)

                assert not future.done()

        assert future.result(timeout=15)


# ==========================================
# SAFE ERROR OUTPUT
# ==========================================

def test_capacity_error_does_not_expose_credentials(
    guard,
    encoded_hash,
):

    with crypto_operation():

        with crypto_operation():

            with pytest.raises(CryptoCapacityError) as error:

                verify_password(
                    PASSWORD,
                    encoded_hash,
                )

    message = str(error.value)

    assert PASSWORD not in message

    assert encoded_hash not in message

    assert message == (
        "Authentication processing is temporarily busy."
    )


def test_operational_error_does_not_expose_credentials(
    guard,
    encoded_hash,
    monkeypatch,
):

    class FailingVerifier:

        def verify(self, stored_hash, password):

            raise VerificationError(
                f"{stored_hash}: {password}"
            )

    monkeypatch.setattr(
        password_service,
        "_PASSWORD_HASHER",
        FailingVerifier(),
    )

    with pytest.raises(PasswordServiceError) as error:

        verify_password(
            PASSWORD,
            encoded_hash,
        )

    assert PASSWORD not in str(error.value)

    assert encoded_hash not in str(error.value)

    assert error.value.__suppress_context__


def test_concurrent_operations_do_not_print(
    waiting_guard,
    encoded_hash,
    capsys,
):

    with ThreadPoolExecutor(max_workers=2) as executor:

        futures = [
            executor.submit(
                verify_password,
                PASSWORD,
                encoded_hash,
            )
            for _ in range(4)
        ]

        assert all(
            future.result(timeout=15)
            for future in futures
        )

    captured = capsys.readouterr()

    assert captured.out == ""

    assert captured.err == ""


# ==========================================
# SECURITY CONFIGURATION PRESERVATION
# ==========================================

def test_argon2id_configuration_unchanged(guard):

    result = hash_password(PASSWORD)

    assert result.startswith(
        "$argon2id$v=19$m=65536,t=3,p=4$"
    )

    assert not needs_rehash(result)


def test_default_guard_configuration():

    assert crypto_guard.get_crypto_configuration() == {
        "max_concurrent_operations": 2,
        "acquire_timeout_seconds": 1.0,
        "scope": "process",
    }
