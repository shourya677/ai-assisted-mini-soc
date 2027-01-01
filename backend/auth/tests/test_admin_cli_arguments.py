"""Verify that invalid CLI arguments are never echoed."""

import subprocess
import sys

import pytest

from backend.auth import admin_cli


SYNTHETIC_SECRET = "SyntheticSecretNeverEcho2026!"


@pytest.mark.parametrize(
    "arguments",
    [
        ["--password", SYNTHETIC_SECRET],
        ["--db", "test.db", "--password", SYNTHETIC_SECRET],
        ["--db", "test.db", "--password=" + SYNTHETIC_SECRET],
        ["--db", "test.db", SYNTHETIC_SECRET],
        ["--" + SYNTHETIC_SECRET],
        ["--db"],
        [],
    ],
)
def test_argument_errors_are_sanitized(
    arguments,
    capsys,
):

    with pytest.raises(SystemExit) as error:

        admin_cli.main(arguments)

    assert error.value.code == 2

    output = capsys.readouterr()

    combined = output.out + output.err

    assert SYNTHETIC_SECRET not in combined

    assert (
        "Invalid command-line arguments."
        in output.err
    )

    assert "Traceback" not in combined


def test_subprocess_argument_confidentiality():

    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "backend.auth.admin_cli",
            "--db",
            "test.db",
            "--password",
            SYNTHETIC_SECRET,
        ],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )

    assert result.returncode == 2

    combined = result.stdout + result.stderr

    assert SYNTHETIC_SECRET not in combined

    assert (
        "Invalid command-line arguments."
        in result.stderr
    )


def test_help_remains_available(capsys):

    with pytest.raises(SystemExit) as error:

        admin_cli.main(["--help"])

    assert error.value.code == 0

    output = capsys.readouterr()

    assert "--db" in output.out
    assert "--password" not in output.out
    assert output.err == ""
