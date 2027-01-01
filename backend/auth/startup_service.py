"""
Application startup services for AI-Assisted Mini SOC.

Responsibilities:
- Validate HTTP authentication configuration.
- Resolve the explicit database location.
- Initialize the existing SOC database.
- Initialize the authentication schema.
- Prepare the authentication service.

This module does not initialize the application on import.
"""

from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

from backend.auth.authentication_service import (
    initialize_authentication_service,
)

from backend.auth.http_config import (
    HttpAuthConfig,
    load_http_auth_config,
)

from backend.database.auth_migration import (
    initialize_auth_schema,
)

from backend.security.audit_service import initialize_audit_schema

from backend.database.init_db import (
    initialize_database,
)


@dataclass(frozen=True, slots=True)
class StartupState:
    """Validated application startup state."""

    database_path: Path
    http_config: HttpAuthConfig


def resolve_database_path(
    db_path: str | Path,
) -> Path:
    """Require an explicit database location."""

    if not isinstance(db_path, (str, Path)):
        raise ValueError("Invalid database path.")

    if isinstance(db_path, str) and not db_path.strip():
        raise ValueError("Invalid database path.")

    path = Path(db_path).resolve()

    if path.exists() and not path.is_file():
        raise ValueError("Invalid database path.")

    return path


def initialize_application(
    *,
    db_path: str | Path,
    environ: Mapping[str, str] | None = None,
) -> StartupState:
    """Initialize required services before serving requests."""

    config = load_http_auth_config(environ)

    database = resolve_database_path(db_path)

    initialize_database(database)

    initialize_auth_schema(database)

    initialize_audit_schema(database)

    initialize_authentication_service()

    return StartupState(
        database_path=database,
        http_config=config,
    )
