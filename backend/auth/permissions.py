"""Centralized role-based access control policy for the Mini SOC."""

from enum import StrEnum
from types import MappingProxyType


class Permission(StrEnum):
    """Explicit permissions supported by the SOC authorization policy."""

    DASHBOARD_READ = "dashboard:read"
    ALERTS_READ = "alerts:read"
    ALERTS_ACKNOWLEDGE = "alerts:acknowledge"
    ALERTS_RESOLVE = "alerts:resolve"

    INCIDENTS_READ = "incidents:read"
    INCIDENTS_UPDATE = "incidents:update"

    LOGS_UPLOAD = "logs:upload"
    LOGS_ANALYZE = "logs:analyze"

    ML_READ = "ml:read"
    ML_ANALYZE = "ml:analyze"

    USERS_MANAGE = "users:manage"
    AUDIT_READ = "audit:read"


READ_PERMISSIONS = frozenset({
    Permission.DASHBOARD_READ,
    Permission.ALERTS_READ,
    Permission.INCIDENTS_READ,
    Permission.ML_READ,
})


ANALYST_PERMISSIONS = READ_PERMISSIONS | frozenset({
    Permission.ALERTS_ACKNOWLEDGE,
    Permission.ALERTS_RESOLVE,
    Permission.INCIDENTS_UPDATE,
    Permission.LOGS_UPLOAD,
    Permission.LOGS_ANALYZE,
    Permission.ML_ANALYZE,
})


ADMIN_PERMISSIONS = ANALYST_PERMISSIONS | frozenset({
    Permission.USERS_MANAGE,
    Permission.AUDIT_READ,
})


ROLE_PERMISSIONS = MappingProxyType({
    "ADMIN": ADMIN_PERMISSIONS,
    "ANALYST": ANALYST_PERMISSIONS,
    "VIEWER": READ_PERMISSIONS,
})


def get_role_permissions(role: str) -> frozenset[Permission]:
    """Return immutable permissions; unknown roles receive none."""

    if not isinstance(role, str):
        return frozenset()

    return ROLE_PERMISSIONS.get(role, frozenset())


def has_permission(
    role: str,
    permission: Permission,
) -> bool:
    """Check one explicitly defined permission, denying invalid input."""

    if not isinstance(permission, Permission):
        return False

    return permission in get_role_permissions(role)
