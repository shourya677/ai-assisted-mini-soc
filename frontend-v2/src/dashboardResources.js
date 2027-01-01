import { api } from "./api.js";

// ============================================================
// DASHBOARD RESOURCE DEFINITIONS
// ============================================================

export const DASHBOARD_RESOURCES = Object.freeze([
  "health",
  "alertStats",
  "alerts",
  "incidents",
  "mlStats",
]);

// ============================================================
// RESOURCE REFRESH GROUPS
// ============================================================

export const REFRESH_GROUPS = Object.freeze({
  ALL: DASHBOARD_RESOURCES,

  SECURITY: Object.freeze([
    "alertStats",
    "alerts",
  ]),

  LOG_ANALYSIS: Object.freeze([
    "alertStats",
    "alerts",
    "incidents",
  ]),

  ML: Object.freeze([
    "mlStats",
  ]),

  INCIDENTS: Object.freeze([
    "incidents",
  ]),
});

// ============================================================
// RESOURCE FETCHERS
// ============================================================

const resourceFetchers = Object.freeze({
  health: ({ signal }) =>
    api.health({ signal }),

  alertStats: ({ signal }) =>
    api.alertStats({ signal }),

  alerts: ({ signal }) =>
    api.alerts({ signal }),

  incidents: ({ signal }) =>
    api.incidents({ signal }),

  mlStats: ({ signal }) =>
    api.mlAlertStats({ signal }),
});

// ============================================================
// RESOURCE VALIDATION
// ============================================================

export function normalizeResources(
  resources = DASHBOARD_RESOURCES
) {
  if (!Array.isArray(resources)) {
    throw new TypeError(
      "Dashboard resources must be an array."
    );
  }

  const uniqueResources = [...new Set(resources)];

  for (const resource of uniqueResources) {
    if (!DASHBOARD_RESOURCES.includes(resource)) {
      throw new Error(
        `Unknown dashboard resource: ${resource}`
      );
    }
  }

  return uniqueResources;
}

// ============================================================
// FETCH AN INDIVIDUAL DASHBOARD RESOURCE
// ============================================================

export async function fetchDashboardResource(
  resource,
  { signal } = {}
) {
  if (!DASHBOARD_RESOURCES.includes(resource)) {
    throw new Error(
      `Unknown dashboard resource: ${resource}`
    );
  }

  if (signal?.aborted) {
    throw (
      signal.reason ??
      new DOMException(
        "Dashboard request cancelled.",
        "AbortError"
      )
    );
  }

  return resourceFetchers[resource]({ signal });
}

// ============================================================
// MERGE PARTIAL DASHBOARD DATA
// ============================================================

export function mergeDashboardData(
  previousData,
  resourceUpdates
) {
  if (
    resourceUpdates === null ||
    typeof resourceUpdates !== "object" ||
    Array.isArray(resourceUpdates)
  ) {
    throw new TypeError(
      "Dashboard resource updates must be an object."
    );
  }

  const resources = normalizeResources(
    Object.keys(resourceUpdates)
  );

  if (resources.length === 0) {
    return previousData;
  }

  const nextData = {
    ...(previousData ?? {}),
  };

  for (const resource of resources) {
    nextData[resource] = resourceUpdates[resource];
  }

  return nextData;
}