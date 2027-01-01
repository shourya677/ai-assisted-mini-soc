
"""HTTP request and response schemas for Mini SOC authentication."""

from typing import Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    SecretStr,
    field_validator,
)

from backend.auth.password_policy import (
    MAX_PASSWORD_LENGTH,
    validate_login_password,
)

from backend.auth.user_repository import (
    normalize_username,
)


UserRole = Literal[
    "ADMIN",
    "ANALYST",
    "VIEWER",
]


class LoginRequest(BaseModel):
    """Validate incoming authentication credentials."""

    model_config = ConfigDict(
        extra="forbid",
        strict=True,
        hide_input_in_errors=True,
    )

    username: str = Field(
        min_length=3,
        max_length=64,
        repr=False,
    )

    password: SecretStr = Field(
        min_length=1,
        max_length=MAX_PASSWORD_LENGTH,
        repr=False,
    )

    @field_validator("username")
    @classmethod
    def validate_username(
        cls,
        value: str,
    ) -> str:

        try:

            return normalize_username(value)

        except ValueError:

            raise ValueError(
                "Invalid authentication credentials."
            ) from None

    @field_validator("password")
    @classmethod
    def validate_password(
        cls,
        value: SecretStr,
    ) -> SecretStr:

        try:

            validate_login_password(
                value.get_secret_value()
            )

        except ValueError:

            raise ValueError(
                "Invalid authentication credentials."
            ) from None

        return value


class AuthenticatedUserResponse(BaseModel):
    """Public authenticated identity without secret credentials."""

    model_config = ConfigDict(
        extra="forbid",
        strict=True,
        frozen=True,
    )

    user_id: int = Field(gt=0)

    username: str = Field(
        min_length=3,
        max_length=64,
    )

    role: UserRole

    expires_at: int = Field(gt=0)


class LoginResponse(BaseModel):
    """Successful login response."""

    model_config = ConfigDict(
        extra="forbid",
        strict=True,
        frozen=True,
    )

    status: Literal["authenticated"] = "authenticated"

    user: AuthenticatedUserResponse


class LogoutResponse(BaseModel):
    """Successful logout response."""

    model_config = ConfigDict(
        extra="forbid",
        strict=True,
        frozen=True,
    )

    status: Literal["logged_out"] = "logged_out"
