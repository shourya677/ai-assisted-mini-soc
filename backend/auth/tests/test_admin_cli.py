"""Permanent security tests for the administrator CLI."""

import getpass
import sqlite3
import warnings

from contextlib import closing
from unittest.mock import Mock

import pytest

from backend.auth import admin_cli

from backend.auth.admin_provisioning import (
    AdministratorAlreadyExistsError,
    UsernameAlreadyExistsError,
    ProvisioningDatabaseError,
)

from backend.auth.crypto_guard import (
    CryptoCapacityError,
)

from backend.auth.password_service import (
    PasswordServiceError,
    verify_password,
)

from backend.auth.user_repository import (
    get_user_credentials,
)

from backend.database.auth_migration import (
    initialize_auth_schema,
)


PASSWORD = "Synthetic CLI security test password 2026!"


@pytest.fixture
def database(tmp_path):

    path = tmp_path / "cli.db"

    path.touch()

    initialize_auth_schema(path)

    return path


@pytest.fixture
def interactive(monkeypatch, capsys):

    import sys
    from types import SimpleNamespace

    class TerminalProxy:

        def __init__(self, stream_name):

            self.stream_name = stream_name

        def isatty(self):

            return True

        def __getattr__(self, name):

            stream = getattr(
                sys,
                self.stream_name,
            )

            return getattr(stream, name)

    simulated_sys = SimpleNamespace(
        stdin=TerminalProxy("stdin"),
        stderr=TerminalProxy("stderr"),
        stdout=TerminalProxy("stdout"),
    )

    monkeypatch.setattr(
        admin_cli,
        "sys",
        simulated_sys,
    )

    username = Mock(
        return_value="TestAdmin"
    )

    passwords = Mock(
        side_effect=[PASSWORD, PASSWORD]
    )

    monkeypatch.setattr(
        "builtins.input",
        username,
    )

    monkeypatch.setattr(
        getpass,
        "getpass",
        passwords,
    )

    return username, passwords


def count_users(database):

    with closing(
        sqlite3.connect(database)
    ) as connection:

        return connection.execute(
            "SELECT COUNT(*) FROM users"
        ).fetchone()[0]


def run_cli(database):

    return admin_cli.main(
        ["--db", str(database)]
    )


def test_successful_provisioning(
    database,
    interactive,
    capsys,
):

    assert run_cli(database) == 0

    output = capsys.readouterr()

    assert "Administrator successfully created." in output.out
    assert "Username: testadmin" in output.out
    assert "Role: ADMIN" in output.out
    assert "Active: Yes" in output.out
    assert output.err == ""

    assert count_users(database) == 1

    credentials = get_user_credentials(
        "testadmin",
        db_path=database,
    )

    assert verify_password(
        PASSWORD,
        credentials["password_hash"],
    )


def test_sensitive_values_not_printed(
    database,
    interactive,
    capsys,
):

    assert run_cli(database) == 0

    output = capsys.readouterr()

    combined = output.out + output.err

    credentials = get_user_credentials(
        "testadmin",
        db_path=database,
    )

    assert PASSWORD not in combined
    assert credentials["password_hash"] not in combined
    assert "$argon2" not in combined


def test_password_uses_hidden_input(
    database,
    interactive,
):

    username, passwords = interactive

    assert run_cli(database) == 0

    assert username.call_count == 1
    assert passwords.call_count == 2

    assert passwords.call_args_list[0].kwargs == {
        "prompt": "Password:"
        + " "
    }

    assert passwords.call_args_list[1].kwargs == {
        "prompt": "Confirm password:"
        + " "
    }


def test_no_automatic_session(
    database,
    interactive,
):

    assert run_cli(database) == 0

    with closing(
        sqlite3.connect(database)
    ) as connection:

        assert connection.execute(
            "SELECT COUNT(*) FROM auth_sessions"
        ).fetchone()[0] == 0


@pytest.mark.parametrize(
    "username",
    [
        "",
        "ab",
        "invalid username",
        "a" * 65,
        "admin\x00",
        "admin@example.com",
    ],
)
def test_invalid_username(
    database,
    interactive,
    username,
):

    username_input, passwords = interactive

    username_input.return_value = username

    assert run_cli(database) == 1
    assert passwords.call_count == 0
    assert count_users(database) == 0


@pytest.mark.parametrize(
    "password",
    [
        "",
        "short",
        "a" * 14,
        " " * 15,
        "a" * 129,
        "valid-password\x00",
    ],
)
def test_weak_password(
    database,
    interactive,
    password,
):

    _, passwords = interactive

    passwords.side_effect = [password]

    assert run_cli(database) == 1
    assert passwords.call_count == 1
    assert count_users(database) == 0


@pytest.mark.parametrize(
    "confirmation",
    [
        "",
        PASSWORD + " ",
        PASSWORD.lower(),
        "Different synthetic password!",
    ],
)
def test_password_confirmation(
    database,
    interactive,
    confirmation,
    capsys,
):

    _, passwords = interactive

    passwords.side_effect = [
        PASSWORD,
        confirmation,
    ]

    assert run_cli(database) == 1

    output = capsys.readouterr()

    assert (
        "Password confirmation does not match."
        in output.err
    )

    assert PASSWORD not in output.err
    assert count_users(database) == 0


@pytest.mark.parametrize(
    "stream",
    ["stdin", "stderr"],
)
def test_non_interactive_stream_rejected(
    database,
    interactive,
    monkeypatch,
    stream,
):

    username, passwords = interactive

    monkeypatch.setattr(
        getattr(admin_cli.sys, stream),
        "isatty",
        lambda: False,
    )

    assert run_cli(database) == 1

    assert username.call_count == 0
    assert passwords.call_count == 0
    assert count_users(database) == 0


def test_password_echo_fallback_rejected(
    database,
    interactive,
    capsys,
):

    _, passwords = interactive

    def unsafe_input(**kwargs):

        warnings.warn(
            "Synthetic echo fallback",
            getpass.GetPassWarning,
        )

        pytest.fail(
            "Password fallback should be interrupted."
        )

    passwords.side_effect = unsafe_input

    assert run_cli(database) == 1

    output = capsys.readouterr()

    assert (
        "Secure interactive input is unavailable."
        in output.err
    )

    assert count_users(database) == 0


@pytest.mark.parametrize(
    "error_type",
    [KeyboardInterrupt, EOFError],
)
@pytest.mark.parametrize(
    "stage",
    [
        "username",
        "password",
        "confirmation",
    ],
)
def test_interrupted_input(
    database,
    interactive,
    error_type,
    stage,
    capsys,
):

    username, passwords = interactive

    if stage == "username":

        username.side_effect = error_type()

    elif stage == "password":

        passwords.side_effect = error_type()

    else:

        passwords.side_effect = [
            PASSWORD,
            error_type(),
        ]

    assert run_cli(database) == 130

    output = capsys.readouterr()

    assert "cancelled" in output.err
    assert PASSWORD not in output.err
    assert count_users(database) == 0


@pytest.mark.parametrize(
    "error_type,expected_message",
    [
        (
            AdministratorAlreadyExistsError,
            "An administrator already exists.",
        ),
        (
            UsernameAlreadyExistsError,
            "The requested username already exists.",
        ),
        (
            ProvisioningDatabaseError,
            "could not access the selected initialized database",
        ),
        (
            CryptoCapacityError,
            "temporarily busy",
        ),
        (
            PasswordServiceError,
            "Password processing could not be completed.",
        ),
        (
            RuntimeError,
            "Administrator provisioning could not be confirmed.",
        ),
    ],
)
def test_safe_exception_messages(
    database,
    interactive,
    monkeypatch,
    capsys,
    error_type,
    expected_message,
):

    internal_message = (
        "SENSITIVE INTERNAL DETAILS "
        + PASSWORD
    )

    monkeypatch.setattr(
        admin_cli,
        "provision_initial_admin",
        Mock(
            side_effect=error_type(
                internal_message
            )
        ),
    )

    assert run_cli(database) == 1

    output = capsys.readouterr()

    combined = output.out + output.err

    assert expected_message in output.err
    assert internal_message not in combined
    assert PASSWORD not in combined
    assert "Traceback" not in combined
    assert count_users(database) == 0


def test_missing_database_avoids_prompts(
    tmp_path,
    interactive,
):

    username, passwords = interactive

    missing = tmp_path / "missing.db"

    assert run_cli(missing) == 1

    assert not missing.exists()
    assert username.call_count == 0
    assert passwords.call_count == 0


def test_directory_database_rejected(
    tmp_path,
    interactive,
):

    username, passwords = interactive

    assert run_cli(tmp_path) == 1

    assert username.call_count == 0
    assert passwords.call_count == 0


def test_uninitialized_database_rejected(
    tmp_path,
    interactive,
):

    path = tmp_path / "uninitialized.db"

    path.touch()

    assert run_cli(path) == 1


def test_duplicate_admin_rejected(
    database,
    interactive,
    capsys,
):

    _, passwords = interactive

    assert run_cli(database) == 0

    passwords.side_effect = [
        PASSWORD,
        PASSWORD,
    ]

    assert run_cli(database) == 1

    output = capsys.readouterr()

    assert "An administrator already exists." in output.err
    assert count_users(database) == 1


@pytest.mark.parametrize(
    "arguments",
    [
        [],
        ["--db"],
        ["--d", "test.db"],
        ["--database", "test.db"],
        ["--db", "test.db", "--password", "secret"],
        ["--db", "test.db", "--username", "admin"],
        ["--db", "test.db", "--role", "ADMIN"],
        ["--db", "test.db", "--force"],
    ],
)
def test_invalid_cli_arguments(arguments):

    with pytest.raises(SystemExit) as error:

        admin_cli.main(arguments)

    assert error.value.code == 2


def test_help_contains_no_password_argument(capsys):

    with pytest.raises(SystemExit) as error:

        admin_cli.main(["--help"])

    assert error.value.code == 0

    output = capsys.readouterr()

    assert "--db" in output.out
    assert "--password" not in output.out
    assert "--force" not in output.out


def test_cli_constants():

    assert admin_cli.EXIT_SUCCESS == 0
    assert admin_cli.EXIT_FAILURE == 1
    assert admin_cli.EXIT_USAGE_ERROR == 2
    assert admin_cli.EXIT_INTERRUPTED == 130
