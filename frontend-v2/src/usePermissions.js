import { useMemo } from "react";

import { useAuth } from "./useAuth.js";

import {
  getCapabilities,
  hasPermission,
} from "./permissions.js";

/**
 * Derive interface permissions exclusively from
 * the current authenticated session identity.
 */
export function usePermissions() {
  const { user, isAuthenticated } = useAuth();

  const role = isAuthenticated
    ? user?.role ?? null
    : null;

  return useMemo(() => {
    return Object.freeze({
      role,

      ...getCapabilities(role),

      can: (permission) =>
        hasPermission(role, permission),
    });
  }, [role]);
}
