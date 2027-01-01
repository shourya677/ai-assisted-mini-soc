// BEGIN LEGACY AUTHENTICATED TEST ENVIRONMENT
// Synthetic CSRF token for mocked HTTP requests only.
// Never imported by production application code.

if (globalThis.document === undefined) {
  Object.defineProperty(globalThis, "document", {
    configurable: true,
    writable: true,
    value: {
      cookie: "soc_csrf=" + "A".repeat(43),
    },
  });
}

// END LEGACY AUTHENTICATED TEST ENVIRONMENT

import test from "node:test";
import assert from "node:assert/strict";

import { api } from "../src/api.js";

import {
  REFRESH_GROUPS,
  fetchDashboardResource,
  mergeDashboardData,
} from "../src/dashboardResources.js";

// ============================================================
// TEST HELPERS
// ============================================================

function createResponse(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json",
    },
  });
}

function mockFetch(t, handler) {
  const originalFetch = globalThis.fetch;

  globalThis.fetch = handler;

  t.after(() => {
    globalThis.fetch = originalFetch;
  });
}

function createTestFile() {
  return new File(
    ["sample security log event"],
    "security_test.log",
    {
      type: "text/plain",
    }
  );
}

function createInitialDashboard() {
  return {
    health: {
      status: "healthy",
    },

    alertStats: {
      total: 10,
      open: 10,
    },

    alerts: {
      alerts: [
        {
          id: 10,
          severity: "HIGH",
          status: "OPEN",
        },
      ],
    },

    incidents: {
      total: 2,
      incidents: [
        {
          incident_id: "INC-002",
          status: "OPEN",
        },
      ],
    },

    mlStats: {
      total: 4,
      unassessed: 4,
    },
  };
}

// ============================================================
// MOCK BACKEND
// ============================================================

function createMockBackend(t, options = {}) {
  const requests = [];

  let totalAlerts = 10;
  let totalIncidents = 2;
  let analysisRuns = 0;

  let analysisCompleted = false;

  mockFetch(t, async (url, requestOptions = {}) => {
    const method = (
      requestOptions.method || "GET"
    ).toUpperCase();

    requests.push({
      url,
      method,
      analysisCompleted,
    });

    // --------------------------------------------------------
    // LOG ANALYSIS
    // --------------------------------------------------------

    if (
      method === "POST" &&
      url === "/api/logs/analyze"
    ) {
      analysisCompleted = false;

      if (options.failAnalysis) {
        return createResponse(
          {
            detail: "Log analysis failed.",
          },
          500
        );
      }

      // Simulate asynchronous backend processing.
      await Promise.resolve();

      analysisRuns += 1;
      totalAlerts += 2;
      totalIncidents += 1;

      analysisCompleted = true;

      return createResponse({
        filename: "security_test.log",
        alerts_found: 2,
        incidents_created: 1,

        alerts: [
          {
            rule: "Brute Force Detection",
            severity: "HIGH",
          },
        ],

        incidents: [
          {
            incident_id: `INC-${totalIncidents}`,
            status: "OPEN",
          },
        ],
      });
    }

    // --------------------------------------------------------
    // ALERT STATISTICS
    // --------------------------------------------------------

    if (
      method === "GET" &&
      url === "/api/alerts/stats"
    ) {
      if (
        options.failStats ||
        options.failAllRefreshes
      ) {
        return createResponse(
          {
            detail: "Alert statistics unavailable.",
          },
          503
        );
      }

      return createResponse({
        total: totalAlerts,
        open: totalAlerts,
      });
    }

    // --------------------------------------------------------
    // RECENT SECURITY ALERTS
    // --------------------------------------------------------

    if (
      method === "GET" &&
      url === "/api/alerts?limit=10"
    ) {
      if (
        options.failAlerts ||
        options.failAllRefreshes
      ) {
        return createResponse(
          {
            detail: "Recent alerts unavailable.",
          },
          503
        );
      }

      return createResponse({
        alerts: [
          {
            id: totalAlerts,
            rule: "Brute Force Detection",
            severity: "HIGH",
            status: "OPEN",
          },
        ],
      });
    }

    // --------------------------------------------------------
    // INCIDENTS
    // --------------------------------------------------------

    if (
      method === "GET" &&
      url === "/api/incidents"
    ) {
      if (
        options.failIncidents ||
        options.failAllRefreshes
      ) {
        return createResponse(
          {
            detail: "Incidents unavailable.",
          },
          503
        );
      }

      return createResponse({
        total: totalIncidents,

        incidents: [
          {
            incident_id: `INC-${totalIncidents}`,
            status: "OPEN",
          },
        ],
      });
    }

    // Any unrelated request is unexpected.
    throw new Error(
      `Unexpected request: ${method} ${url}`
    );
  });

  return {
    requests,

    getAnalysisRuns() {
      return analysisRuns;
    },

    getReadRequests() {
      return requests.filter(
        (request) => request.method === "GET"
      );
    },

    countRequests(url, method = "GET") {
      return requests.filter(
        (request) =>
          request.url === url &&
          request.method === method
      ).length;
    },
  };
}

// ============================================================
// LOG ANALYSIS REFRESH WORKFLOW
// ============================================================

async function runLogRefresh(
  previousData = createInitialDashboard()
) {
  // Complete the mutation before requesting fresh resources.
  const analysis = await api.analyzeLogFile(
    createTestFile()
  );

  const controller = new AbortController();

  const resources = REFRESH_GROUPS.LOG_ANALYSIS;

  const results = await Promise.allSettled(
    resources.map((resource) =>
      fetchDashboardResource(resource, {
        signal: controller.signal,
      })
    )
  );

  const successful = [];
  const failed = [];
  const updates = {};

  results.forEach((result, index) => {
    const resource = resources[index];

    if (result.status === "fulfilled") {
      successful.push(resource);

      updates[resource] = result.value;
    } else {
      failed.push({
        resource,

        message:
          result.reason?.message ||
          "Unknown refresh error.",
      });
    }
  });

  const dashboard = mergeDashboardData(
    previousData,
    updates
  );

  return {
    analysis,
    dashboard,
    successful,
    failed,
  };
}

// ============================================================
// LOG-W01: REQUEST COUNT
// ============================================================

test(
  "Successful log analysis uses three follow-up GET requests",
  async (t) => {
    const backend = createMockBackend(t);

    const result = await runLogRefresh();

    assert.equal(
      result.analysis.alerts_found,
      2
    );

    assert.equal(
      result.analysis.incidents_created,
      1
    );

    assert.equal(
      backend.getReadRequests().length,
      3
    );

    assert.equal(
      backend.countRequests(
        "/api/logs/analyze",
        "POST"
      ),
      1
    );

    assert.equal(
      backend.requests.length,
      4
    );

    assert.equal(
      result.failed.length,
      0
    );
  }
);

// ============================================================
// LOG-W02: RESOURCE ISOLATION
// ============================================================

test(
  "Log analysis does not refresh unrelated dashboard resources",
  async (t) => {
    const backend = createMockBackend(t);

    await runLogRefresh();

    assert.equal(
      backend.countRequests("/api/health"),
      0
    );

    assert.equal(
      backend.countRequests(
        "/api/ml-alerts/stats"
      ),
      0
    );

    assert.equal(
      backend.countRequests(
        "/api/alerts/stats"
      ),
      1
    );

    assert.equal(
      backend.countRequests(
        "/api/alerts?limit=10"
      ),
      1
    );

    assert.equal(
      backend.countRequests(
        "/api/incidents"
      ),
      1
    );
  }
);

// ============================================================
// LOG-W03: MUTATION AND REFRESH ORDERING
// ============================================================

test(
  "Dashboard refresh starts only after log analysis completes",
  async (t) => {
    const backend = createMockBackend(t);

    await runLogRefresh();

    assert.equal(
      backend.requests[0].method,
      "POST"
    );

    assert.equal(
      backend.requests[0].url,
      "/api/logs/analyze"
    );

    for (const request of backend.getReadRequests()) {
      assert.equal(
        request.analysisCompleted,
        true
      );
    }
  }
);

// ============================================================
// LOG-W04: UPDATED STATISTICS
// ============================================================

test(
  "Log analysis refresh retrieves updated alert statistics",
  async (t) => {
    createMockBackend(t);

    const result = await runLogRefresh();

    assert.equal(
      result.dashboard.alertStats.total,
      12
    );

    assert.equal(
      result.dashboard.alertStats.open,
      12
    );

    assert.ok(
      result.successful.includes("alertStats")
    );
  }
);

// ============================================================
// LOG-W05: UPDATED RECENT ALERTS
// ============================================================

test(
  "Log analysis refresh retrieves updated recent alerts",
  async (t) => {
    createMockBackend(t);

    const result = await runLogRefresh();

    assert.equal(
      result.dashboard.alerts.alerts[0].id,
      12
    );

    assert.equal(
      result.dashboard.alerts.alerts[0].severity,
      "HIGH"
    );

    assert.ok(
      result.successful.includes("alerts")
    );
  }
);

// ============================================================
// LOG-W06: UPDATED INCIDENTS
// ============================================================

test(
  "Log analysis refresh retrieves updated incidents",
  async (t) => {
    createMockBackend(t);

    const result = await runLogRefresh();

    assert.equal(
      result.dashboard.incidents.total,
      3
    );

    assert.equal(
      result.dashboard.incidents.incidents[0]
        .incident_id,
      "INC-3"
    );

    assert.ok(
      result.successful.includes("incidents")
    );
  }
);

// ============================================================
// LOG-W07: PRESERVE UNAFFECTED RESOURCES
// ============================================================

test(
  "Log analysis preserves unaffected health and ML resources",
  async (t) => {
    createMockBackend(t);

    const previousData =
      createInitialDashboard();

    const result = await runLogRefresh(
      previousData
    );

    assert.strictEqual(
      result.dashboard.health,
      previousData.health
    );

    assert.strictEqual(
      result.dashboard.mlStats,
      previousData.mlStats
    );

    assert.equal(
      result.dashboard.mlStats.total,
      4
    );

    assert.equal(
      previousData.alertStats.total,
      10
    );

    assert.equal(
      previousData.incidents.total,
      2
    );
  }
);

// ============================================================
// LOG-W08: FAILED MUTATION
// ============================================================

test(
  "Failed log analysis does not trigger dashboard refresh",
  async (t) => {
    const backend = createMockBackend(t, {
      failAnalysis: true,
    });

    await assert.rejects(
      runLogRefresh(),
      { name: "ApiError", code: "SERVER_ERROR", retryable: false, outcomeUnknown: true }
    );

    assert.equal(
      backend.getReadRequests().length,
      0
    );

    assert.equal(
      backend.requests.length,
      1
    );

    assert.equal(
      backend.getAnalysisRuns(),
      0
    );
  }
);

// ============================================================
// LOG-W09: PARTIAL STATISTICS FAILURE
// ============================================================

test(
  "Statistics refresh failure preserves other successful resources",
  async (t) => {
    createMockBackend(t, {
      failStats: true,
    });

    const previousData =
      createInitialDashboard();

    const result = await runLogRefresh(
      previousData
    );

    assert.equal(
      result.analysis.alerts_found,
      2
    );

    assert.equal(
      result.failed.length,
      1
    );

    assert.equal(
      result.failed[0].resource,
      "alertStats"
    );

    assert.strictEqual(
      result.dashboard.alertStats,
      previousData.alertStats
    );

    assert.equal(
      result.dashboard.alerts.alerts[0].id,
      12
    );

    assert.equal(
      result.dashboard.incidents.total,
      3
    );
  }
);

// ============================================================
// LOG-W10: INCIDENT REFRESH FAILURE
// ============================================================

test(
  "Incident refresh failure preserves successful log analysis",
  async (t) => {
    createMockBackend(t, {
      failIncidents: true,
    });

    const previousData =
      createInitialDashboard();

    const result = await runLogRefresh(
      previousData
    );

    assert.equal(
      result.analysis.incidents_created,
      1
    );

    assert.equal(
      result.failed.length,
      1
    );

    assert.equal(
      result.failed[0].resource,
      "incidents"
    );

    assert.strictEqual(
      result.dashboard.incidents,
      previousData.incidents
    );

    assert.equal(
      result.dashboard.alertStats.total,
      12
    );

    assert.equal(
      result.dashboard.alerts.alerts[0].id,
      12
    );
  }
);

// ============================================================
// LOG-W11: COMPLETE REFRESH FAILURE
// ============================================================

test(
  "Complete dashboard refresh failure preserves successful analysis",
  async (t) => {
    const backend = createMockBackend(t, {
      failAllRefreshes: true,
    });

    const previousData =
      createInitialDashboard();

    const result = await runLogRefresh(
      previousData
    );

    assert.equal(
      result.analysis.alerts_found,
      2
    );

    assert.equal(
      result.analysis.incidents_created,
      1
    );

    assert.equal(
      result.successful.length,
      0
    );

    assert.equal(
      result.failed.length,
      3
    );

    assert.strictEqual(
      result.dashboard,
      previousData
    );

    // Three logical refresh failures, each with one retry.
    assert.equal(
      backend.getReadRequests().length,
      6
    );

    assert.equal(
      backend.getAnalysisRuns(),
      1
    );
  }
);

// ============================================================
// LOG-W12: REPEATED ANALYSIS
// ============================================================

test(
  "Repeated log analyses retrieve fresh dashboard resources",
  async (t) => {
    const backend = createMockBackend(t);

    const first = await runLogRefresh();

    const second = await runLogRefresh(
      first.dashboard
    );

    assert.equal(
      first.dashboard.alertStats.total,
      12
    );

    assert.equal(
      second.dashboard.alertStats.total,
      14
    );

    assert.equal(
      first.dashboard.incidents.total,
      3
    );

    assert.equal(
      second.dashboard.incidents.total,
      4
    );

    assert.equal(
      second.dashboard.alerts.alerts[0].id,
      14
    );

    assert.equal(
      backend.getAnalysisRuns(),
      2
    );

    assert.equal(
      backend.getReadRequests().length,
      6
    );

    assert.equal(
      backend.requests.length,
      8
    );
  }
);