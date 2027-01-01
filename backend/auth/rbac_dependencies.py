"""FastAPI authorization dependencies built on authenticated sessions."""

from collections.abc import Callable

from fastapi import Depends, HTTPException

from backend.auth.http_dependencies import (
    require_authenticated_session,
)
from backend.auth.permissions import (
    Permission,
    has_permission,
)
from backend.auth.session_service import SessionIdentity


def require_permission(
    permission: Permission,
) -> Callable[..., SessionIdentity]:
    """Require authentication and one explicitly declared permission."""

    if not isinstance(permission, Permission):
        raise ValueError("Invalid authorization permission.")

    def authorize(
        identity: SessionIdentity = Depends(
            require_authenticated_session
        ),
    ) -> SessionIdentity:
        if not has_permission(identity.role, permission):
            raise HTTPException(
                status_code=403,
                detail="You do not have permission to perform this operation.",
                headers={
                    "Cache-Control": "no-store",
                    "Pragma": "no-cache",
                },
            )

        return identity

    return authorize
