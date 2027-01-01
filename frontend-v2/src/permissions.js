/**
 * Frontend RBAC policy.
 *
 * Used only for interface behavior.
 * Backend authorization remains authoritative.
 */

export const PERMISSIONS = Object.freeze({
  DASHBOARD_READ: "dashboard:read",

  ALERTS_READ: "alerts:read",
  ALERTS_ACKNOWLEDGE: "alerts:acknowledge",
  ALERTS_RESOLVE: "alerts:resolve",

  INCIDENTS_READ: "incidents:read",
  INCIDENTS_UPDATE: "incidents:update",

  LOGS_UPLOAD: "logs:upload",
  LOGS_ANALYZE: "logs:analyze",

  ML_READ: "ml:read",
  ML_ANALYZE: "ml:analyze",

  USERS_MANAGE: "users:manage",
  AUDIT_READ: "audit:read",
});

const READ_PERMISSIONS = Object.freeze([
  PERMISSIONS.DASHBOARD_READ,
  PERMISSIONS.ALERTS_READ,
  PERMISSIONS.INCIDENTS_READ,
  PERMISSIONS.ML_READ,
]);

const ANALYST_PERMISSIONS = Object.freeze([
  ...READ_PERMISSIONS,

  PERMISSIONS.ALERTS_ACKNOWLEDGE,
  PERMISSIONS.ALERTS_RESOLVE,
  PERMISSIONS.INCIDENTS_UPDATE,

  PERMISSIONS.LOGS_UPLOAD,
  PERMISSIONS.LOGS_ANALYZE,

  PERMISSIONS.ML_ANALYZE,
]);

const ADMIN_PERMISSIONS = Object.freeze([
  ...ANALYST_PERMISSIONS,

  PERMISSIONS.USERS_MANAGE,
  PERMISSIONS.AUDIT_READ,
]);

const NO_PERMISSIONS = Object.freeze([]);

const ROLE_PERMISSIONS = Object.freeze({
  ADMIN: ADMIN_PERMISSIONS,
  ANALYST: ANALYST_PERMISSIONS,
  VIEWER: READ_PERMISSIONS,
});

export function getRolePermissions(role) {
  if (
    typeof role !== "string" ||
    !Object.hasOwn(ROLE_PERMISSIONS, role)
  ) {
    return NO_PERMISSIONS;
  }

  return ROLE_PERMISSIONS[role];
}

export function hasPermission(role, permission) {
  if (typeof permission !== "string") {
    return false;
  }

  return getRolePermissions(role).includes(permission);
}

export function getCapabilities(role) {
  const can = (permission) =>
    hasPermission(role, permission);

  return Object.freeze({
    canViewDashboard: can(
      PERMISSIONS.DASHBOARD_READ
    ),

    canViewAlerts: can(
      PERMISSIONS.ALERTS_READ
    ),

    canAcknowledgeAlerts: can(
      PERMISSIONS.ALERTS_ACKNOWLEDGE
    ),

    canResolveAlerts: can(
      PERMISSIONS.ALERTS_RESOLVE
    ),

    canViewIncidents: can(
      PERMISSIONS.INCIDENTS_READ
    ),

    canUpdateIncidents: can(
      PERMISSIONS.INCIDENTS_UPDATE
    ),

    canUploadLogs: can(
      PERMISSIONS.LOGS_UPLOAD
    ),

    canAnalyzeLogs: can(
      PERMISSIONS.LOGS_ANALYZE
    ),

    canViewML: can(
      PERMISSIONS.ML_READ
    ),

    canAnalyzeML: can(
      PERMISSIONS.ML_ANALYZE
    ),

    canManageUsers: can(
      PERMISSIONS.USERS_MANAGE
    ),

    canViewAudit: can(
      PERMISSIONS.AUDIT_READ
    ),
  });
}
