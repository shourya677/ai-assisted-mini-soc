"""Interactive CLI for initial administrator provisioning."""

import argparse
import getpass
import sys
import warnings

from pathlib import Path

from backend.auth.admin_provisioning import (
    provision_initial_admin,
    AdministratorAlreadyExistsError,
    UsernameAlreadyExistsError,
    ProvisioningDatabaseError,
)

from backend.auth.crypto_guard import (
    CryptoCapacityError,
)

from backend.auth.password_policy import (
    PasswordPolicyError,
    validate_new_password,
)

from backend.auth.password_service import (
    PasswordServiceError,
)

from backend.auth.user_repository import (
    normalize_username,
)


EXIT_SUCCESS = 0
EXIT_FAILURE = 1
EXIT_USAGE_ERROR = 2
EXIT_INTERRUPTED = 130


class SecureInputError(RuntimeError):
    """Secure interactive input is unavailable."""


class SafeArgumentParser(argparse.ArgumentParser):
    """Prevent invalid argument values from appearing in errors."""

    def error(self, message):
        self.print_usage(sys.stderr)
        self.exit(
            EXIT_USAGE_ERROR,
            "ERROR: Invalid command-line arguments. "
            "Use --help for supported options.\n",
        )


def build_parser() -> argparse.ArgumentParser:
    """Build the administrator provisioning parser."""

    parser = SafeArgumentParser(
        prog="mini-soc-admin",
        description=(
            "Securely provision the initial administrator "
            "for AI-Assisted Mini SOC."
        ),
        allow_abbrev=False,
    )

    parser.add_argument(
        "--db",
        required=True,
        metavar="DATABASE",
        help=(
            "Path to an existing SQLite database "
            "with an initialized authentication schema."
        ),
    )

    return parser


def _require_interactive_terminal() -> None:
    """Reject redirected or non-interactive input."""

    if not sys.stdin.isatty():

        raise SecureInputError(
            "An interactive terminal is required."
        )

    if not sys.stderr.isatty():

        raise SecureInputError(
            "A secure interactive terminal is required."
        )


def _read_hidden_password(prompt: str) -> str:
    """Read a password without allowing echo fallback."""

    try:

        with warnings.catch_warnings():

            warnings.simplefilter(
                "error",
                getpass.GetPassWarning,
            )

            return getpass.getpass(
                prompt=prompt
            )

    except getpass.GetPassWarning:

        raise SecureInputError(
            "Secure password input is unavailable."
        ) from None


def _validate_database_argument(
    value: str,
) -> Path:
    """Resolve an explicit existing database path."""

    if not isinstance(value, str) or not value.strip():

        raise ProvisioningDatabaseError(
            "An existing database must be selected."
        )

    database = Path(value).resolve()

    if not database.is_file():

        raise ProvisioningDatabaseError(
            "The selected database does not exist."
        )

    return database


def _print_error(message: str) -> None:
    """Write a safe error message to standard error."""

    print(
        f"ERROR: {message}",
        file=sys.stderr,
    )


def main(
    argv: list[str] | None = None,
) -> int:
    """Run interactive initial administrator provisioning."""

    parser = build_parser()

    args = parser.parse_args(argv)

    password = None

    confirmation = None

    try:

        database = _validate_database_argument(
            args.db
        )

        _require_interactive_terminal()

        print()
        print("AI-ASSISTED MINI SOC")
        print("Initial Administrator Provisioning")
        print()
        print(f"Database: {database}")
        print()

        raw_username = input(
            "Administrator username: "
        )

        try:

            username = normalize_username(
                raw_username
            )

        except ValueError:

            _print_error(
                "Invalid administrator username. "
                "Use 3-64 ASCII letters, numbers, "
                "periods, underscores or hyphens."
            )

            return EXIT_FAILURE

        password = _read_hidden_password(
            "Password: "
        )

        validate_new_password(password)

        confirmation = _read_hidden_password(
            "Confirm password: "
        )

        if password != confirmation:

            _print_error(
                "Password confirmation does not match."
            )

            return EXIT_FAILURE

        user = provision_initial_admin(
            username,
            password,
            db_path=database,
        )

        print()
        print("Administrator successfully created.")
        print()
        print(f"User ID: {user['id']}")
        print(f"Username: {user['username']}")
        print(f"Role: {user['role']}")

        active = (
            "Yes"
            if user["is_active"]
            else "No"
        )

        print(f"Active: {active}")
        print()
        print(
            "No authentication session was created."
        )

        return EXIT_SUCCESS

    except PasswordPolicyError:

        _print_error(
            "Password does not meet the security policy. "
            "Use 15-128 characters, no more than "
            "512 UTF-8 bytes, and avoid whitespace-only "
            "passwords or null characters."
        )

        return EXIT_FAILURE

    except AdministratorAlreadyExistsError:

        _print_error(
            "An administrator already exists. "
            "Initial provisioning is unavailable."
        )

        return EXIT_FAILURE

    except UsernameAlreadyExistsError:

        _print_error(
            "The requested username already exists."
        )

        return EXIT_FAILURE

    except ProvisioningDatabaseError:

        _print_error(
            "Administrator provisioning could not "
            "access the selected initialized database."
        )

        return EXIT_FAILURE

    except SecureInputError:

        _print_error(
            "Secure interactive input is unavailable."
        )

        return EXIT_FAILURE

    except CryptoCapacityError:

        _print_error(
            "Authentication processing is temporarily "
            "busy. Try again later."
        )

        return EXIT_FAILURE

    except PasswordServiceError:

        _print_error(
            "Password processing could not be completed."
        )

        return EXIT_FAILURE

    except (KeyboardInterrupt, EOFError):

        print(
            "\nAdministrator provisioning cancelled. "
            "If creation had already started, verify "
            "the database before retrying.",
            file=sys.stderr,
        )

        return EXIT_INTERRUPTED

    except Exception:

        _print_error(
            "Administrator provisioning could not "
            "be confirmed. Verify the database "
            "before retrying."
        )

        return EXIT_FAILURE

    finally:

        # Drop local references to sensitive strings.
        # Python does not guarantee memory zeroization.

        password = None

        confirmation = None


if __name__ == "__main__":

    raise SystemExit(main())
