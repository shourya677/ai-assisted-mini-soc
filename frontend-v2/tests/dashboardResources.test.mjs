import test from "node:test";
import assert from "node:assert/strict";

import {
  DASHBOARD_RESOURCES,
  REFRESH_GROUPS,
  normalizeResources,
  fetchDashboardResource,
  mergeDashboardData,
} from "../src/dashboardResources.js";

// ============================================================
// TEST HELPERS
// ============================================================

function mockFetch(t, handler) {
  const originalFetch = globalThis.fetch;

  globalThis.fetch = handler;

  t.after(() => {
    globalThis.fetch = originalFetch;
  });
}

function createResponse(data) {
  return new Response(
    JSON.stringify(data),
    {
      status: 200,
      headers: {
        "Content-Type": "application/json",
      },
    }
  );
}

// ============================================================
// RESOURCE DEFINITION TESTS
// ============================================================

test("dashboard defines five supported resources", () => {
  assert.deepEqual(
    DASHBOARD_RESOURCES,
    [
      "health",
      "alertStats",
      "alerts",
      "incidents",
      "mlStats",
    ]
  );
});

test("security refresh contains only security resources", () => {
  assert.deepEqual(
    REFRESH_GROUPS.SECURITY,
    ["alertStats", "alerts"]
  );
});

test("ML refresh contains only ML statistics", () => {
  assert.deepEqual(
    REFRESH_GROUPS.ML,
    ["mlStats"]
  );
});

test("log analysis refresh contains affected resources", () => {
  assert.deepEqual(
    REFRESH_GROUPS.LOG_ANALYSIS,
    ["alertStats", "alerts", "incidents"]
  );
});

test("incident refresh contains only incidents", () => {
  assert.deepEqual(
    REFRESH_GROUPS.INCIDENTS,
    ["incidents"]
  );
});

// ============================================================
// RESOURCE VALIDATION TESTS
// ============================================================

test("normalization removes duplicate resources", () => {
  assert.deepEqual(
    normalizeResources([
      "alerts",
      "alertStats",
      "alerts",
    ]),
    ["alerts", "alertStats"]
  );
});

test("normalization rejects unknown resources", () => {
  assert.throws(
    () => normalizeResources(["unknown"]),
    /Unknown dashboard resource/
  );
});

test("normalization rejects non-array input", () => {
  assert.throws(
    () => normalizeResources("alerts"),
    TypeError
  );
});

test("normalization supports an empty resource list", () => {
  assert.deepEqual(
    normalizeResources([]),
    []
  );
});

// ============================================================
// STATE MERGING TESTS
// ============================================================

test("partial refresh preserves unaffected resources", () => {
  const previousData = {
    health: {
      status: "healthy",
    },
    alertStats: {
      total: 10,
    },
    alerts: {
      alerts: [],
    },
    incidents: {
      total: 2,
    },
    mlStats: {
      total: 4,
    },
  };

  const updatedData = mergeDashboardData(
    previousData,
    {
      mlStats: {
        total: 7,
      },
    }
  );

  assert.equal(updatedData.mlStats.total, 7);
  assert.equal(updatedData.alertStats.total, 10);
  assert.equal(updatedData.incidents.total, 2);

  assert.strictEqual(
    updatedData.health,
    previousData.health
  );

  assert.strictEqual(
    updatedData.alerts,
    previousData.alerts
  );

  assert.equal(previousData.mlStats.total, 4);
});

test("partial refresh supports initial null state", () => {
  const result = mergeDashboardData(
    null,
    {
      health: {
        status: "healthy",
      },
    }
  );

  assert.deepEqual(
    result,
    {
      health: {
        status: "healthy",
      },
    }
  );
});

test("empty updates preserve the original state", () => {
  const previousData = {
    mlStats: {
      total: 4,
    },
  };

  assert.strictEqual(
    mergeDashboardData(previousData, {}),
    previousData
  );
});

test("state merging rejects unknown resources", () => {
  assert.throws(
    () =>
      mergeDashboardData(
        {},
        {
          invalidResource: {},
        }
      ),
    /Unknown dashboard resource/
  );
});

test("state merging rejects invalid update objects", () => {
  assert.throws(
    () => mergeDashboardData({}, null),
    TypeError
  );
});

// ============================================================
// RESOURCE REQUEST TESTS
// ============================================================

test("ML resource fetch requests only ML statistics", async (t) => {
  const requests = [];

  mockFetch(t, async (url) => {
    requests.push(url);

    return createResponse({
      total: 7,
      unassessed: 7,
    });
  });

  const result = await fetchDashboardResource(
    "mlStats"
  );

  assert.deepEqual(
    requests,
    ["/api/ml-alerts/stats"]
  );

  assert.equal(result.total, 7);
});

test("security resources use the correct endpoints", async (t) => {
  const requests = [];

  mockFetch(t, async (url) => {
    requests.push(url);

    return createResponse({});
  });

  await Promise.all(
    REFRESH_GROUPS.SECURITY.map(
      (resource) =>
        fetchDashboardResource(resource)
    )
  );

  assert.deepEqual(
    requests.sort(),
    [
      "/api/alerts/stats",
      "/api/alerts?limit=10",
    ].sort()
  );
});

test("all dashboard resources use correct endpoints", async (t) => {
  const requests = [];

  mockFetch(t, async (url) => {
    requests.push(url);

    return createResponse({});
  });

  await Promise.all(
    REFRESH_GROUPS.ALL.map(
      (resource) =>
        fetchDashboardResource(resource)
    )
  );

  assert.deepEqual(
    requests.sort(),
    [
      "/api/health",
      "/api/alerts/stats",
      "/api/alerts?limit=10",
      "/api/incidents",
      "/api/ml-alerts/stats",
    ].sort()
  );
});

test("already cancelled resource does not issue a request", async (t) => {
  let requestCount = 0;

  mockFetch(t, async () => {
    requestCount += 1;

    return createResponse({});
  });

  const controller = new AbortController();

  controller.abort();

  await assert.rejects(
    fetchDashboardResource(
      "health",
      {
        signal: controller.signal,
      }
    ),
    {
      name: "AbortError",
    }
  );

  assert.equal(requestCount, 0);
});

test("unknown resource does not issue a request", async (t) => {
  let requestCount = 0;

  mockFetch(t, async () => {
    requestCount += 1;

    return createResponse({});
  });

  await assert.rejects(
    fetchDashboardResource("invalid"),
    /Unknown dashboard resource/
  );

  assert.equal(requestCount, 0);
});

test("resource fetch propagates HTTP errors", async (t) => {
  mockFetch(t, async () => {
    return new Response(
      JSON.stringify({
        detail: "Service unavailable",
      }),
      {
        status: 503,
        headers: {
          "Content-Type": "application/json",
        },
      }
    );
  });

  await assert.rejects(
    fetchDashboardResource("health"),
    { name: "ApiError", code: "SERVER_ERROR", outcomeUnknown: false }
  );
});