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
} from "../src/dashboardResources.js";

// ----------------------------------------------------------
// TEST HELPERS
// ----------------------------------------------------------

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
    [
      "time,source_user,destination_user," +
        "source_computer,destination_computer," +
        "authentication_type,logon_type," +
        "orientation,success\n" +
        "1,U1,U2,C1,C2,NTLM,Network,LogOn,Success",
    ],
    "authentication_test.csv",
    {
      type: "text/csv",
    }
  );
}

// ----------------------------------------------------------
// MOCK BACKEND
// ----------------------------------------------------------

function createMockBackend(t, options = {}) {
  const requests = [];

  let totalAlerts = 4;
  let analysisRuns = 0;

  mockFetch(t, async (url, requestOptions = {}) => {
    const method = (
      requestOptions.method || "GET"
    ).toUpperCase();

    const signal = requestOptions.signal;

    requests.push({
      url,
      method,
    });

    if (signal?.aborted) {
      throw signal.reason;
    }

    // ML analysis endpoint.
    if (
      method === "POST" &&
      url === "/api/ml-detection/analyze"
    ) {
      if (options.failAnalysis) {
        return createResponse(
          {
            detail: "ML analysis failed.",
          },
          500
        );
      }

      analysisRuns += 1;
      totalAlerts += 2;

      return createResponse({
        filename: "authentication_test.csv",
        status: "success",
        model: "Isolation Forest",
        records_processed: 100,
        windows_analyzed: 10,
        anomalies_detected: 2,
        alerts_saved: 2,
      });
    }

    // ML statistics endpoint.
    if (
      method === "GET" &&
      url === "/api/ml-alerts/stats"
    ) {
      if (options.failStats) {
        return createResponse(
          {
            detail: "ML statistics unavailable.",
          },
          503
        );
      }

      return createResponse({
        total: totalAlerts,
        unassessed: totalAlerts,
      });
    }

    // ML alert list endpoint.
    if (
      method === "GET" &&
      url.startsWith("/api/ml-alerts?")
    ) {
      if (options.failList) {
        return createResponse(
          {
            detail: "ML alert list unavailable.",
          },
          503
        );
      }

      return createResponse({
        alerts: Array.from(
          { length: totalAlerts },
          (_, index) => ({
            id: index + 1,
            source_user: `U${index + 1}`,
            source_computer: `C${index + 1}`,
            anomaly_score: -0.125,
            severity: "UNASSESSED",
          })
        ),
      });
    }

    throw new Error(
      `Unexpected request: ${method} ${url}`
    );
  });

  return {
    requests,

    getTotalAlerts() {
      return totalAlerts;
    },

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

// ----------------------------------------------------------
// COORDINATED REFRESH TEST WORKFLOW
// ----------------------------------------------------------

async function runMlRefresh() {
  const analysis = await api.analyzeMlFile(
    createTestFile()
  );

  const childController = new AbortController();

  const parentController = new AbortController();

  // Start child requests.
  const statsPromise = api.mlAlertStats({
    signal: childController.signal,
  });

  const alertsPromise = api.listMlAlerts({
    sourceUser: "",
    sourceComputer: "",
    limit: 11,
    offset: 0,
    signal: childController.signal,
  });

  // Start the targeted parent refresh before awaiting.
  const dashboardPromise = Promise.allSettled(
    REFRESH_GROUPS.ML.map((resource) =>
      fetchDashboardResource(resource, {
        signal: parentController.signal,
      })
    )
  );

  const [stats, alerts, dashboard] =
    await Promise.allSettled([
      statsPromise,
      alertsPromise,
      dashboardPromise,
    ]);

  return {
    analysis,
    stats,
    alerts,
    dashboard,
  };
}

// ----------------------------------------------------------
// ML-01: REQUEST COUNT
// ----------------------------------------------------------

test(
  "Successful ML analysis uses two physical follow-up GET requests",
  async (t) => {
    const backend = createMockBackend(t);

    const result = await runMlRefresh();

    assert.equal(result.analysis.status, "success");

    assert.equal(
      backend.getReadRequests().length,
      2
    );

    assert.equal(backend.requests.length, 3);

    assert.equal(
      backend.countRequests(
        "/api/ml-detection/analyze",
        "POST"
      ),
      1
    );
  }
);

// ----------------------------------------------------------
// ML-02: STATISTICS DEDUPLICATION
// ----------------------------------------------------------

test(
  "ML child and dashboard share one statistics request",
  async (t) => {
    const backend = createMockBackend(t);

    await runMlRefresh();

    assert.equal(
      backend.countRequests("/api/ml-alerts/stats"),
      1
    );
  }
);

// ----------------------------------------------------------
// ML-03: RESOURCE ISOLATION
// ----------------------------------------------------------

test(
  "ML refresh does not request unrelated dashboard resources",
  async (t) => {
    const backend = createMockBackend(t);

    await runMlRefresh();

    assert.equal(
      backend.countRequests("/api/health"),
      0
    );

    assert.equal(
      backend.countRequests("/api/alerts/stats"),
      0
    );

    assert.equal(
      backend.countRequests("/api/alerts?limit=10"),
      0
    );

    assert.equal(
      backend.countRequests("/api/incidents"),
      0
    );

    assert.equal(
      backend.getReadRequests().length,
      2
    );
  }
);

// ----------------------------------------------------------
// ML-04: RESET QUERY
// ----------------------------------------------------------

test(
  "Post-analysis refresh requests the unfiltered first page",
  async (t) => {
    const backend = createMockBackend(t);

    await runMlRefresh();

    const listRequest = backend.requests.find(
      (request) =>
        request.url.startsWith("/api/ml-alerts?")
    );

    assert.ok(listRequest);

    const url = new URL(
      listRequest.url,
      "http://localhost"
    );

    assert.equal(
      url.searchParams.get("limit"),
      "11"
    );

    assert.equal(
      url.searchParams.get("offset"),
      "0"
    );

    assert.equal(
      url.searchParams.has("source_user"),
      false
    );

    assert.equal(
      url.searchParams.has("source_computer"),
      false
    );
  }
);

// ----------------------------------------------------------
// ML-05: STATISTICS CONSISTENCY
// ----------------------------------------------------------

test(
  "Parent and child receive identical updated ML statistics",
  async (t) => {
    const backend = createMockBackend(t);

    const result = await runMlRefresh();

    assert.equal(result.stats.status, "fulfilled");

    assert.equal(
      result.dashboard.status,
      "fulfilled"
    );

    const parentStats = result.dashboard.value[0];

    assert.equal(parentStats.status, "fulfilled");

    assert.deepEqual(
      result.stats.value,
      parentStats.value
    );

    assert.equal(
      result.stats.value.total,
      backend.getTotalAlerts()
    );

    assert.equal(result.stats.value.total, 6);
  }
);

// ----------------------------------------------------------
// ML-06: FAILED ANALYSIS
// ----------------------------------------------------------

test(
  "Failed ML analysis does not trigger follow-up refreshes",
  async (t) => {
    const backend = createMockBackend(t, {
      failAnalysis: true,
    });

    await assert.rejects(
      runMlRefresh(),
      { name: "ApiError", code: "SERVER_ERROR", retryable: false, outcomeUnknown: true }
    );

    assert.equal(
      backend.getReadRequests().length,
      0
    );

    assert.equal(backend.requests.length, 1);

    assert.equal(backend.getAnalysisRuns(), 0);

    assert.equal(backend.getTotalAlerts(), 4);
  }
);

// ----------------------------------------------------------
// ML-07: STATISTICS FAILURE
// ----------------------------------------------------------

test(
  "Statistics failure preserves successful ML alert list",
  async (t) => {
    createMockBackend(t, {
      failStats: true,
    });

    const result = await runMlRefresh();

    assert.equal(result.analysis.status, "success");

    assert.equal(result.stats.status, "rejected");

    assert.equal(result.alerts.status, "fulfilled");

    assert.equal(
      result.alerts.value.alerts.length,
      6
    );
  }
);

// ----------------------------------------------------------
// ML-08: ALERT LIST FAILURE
// ----------------------------------------------------------

test(
  "ML alert list failure preserves successful statistics",
  async (t) => {
    createMockBackend(t, {
      failList: true,
    });

    const result = await runMlRefresh();

    assert.equal(result.analysis.status, "success");

    assert.equal(result.alerts.status, "rejected");

    assert.equal(result.stats.status, "fulfilled");

    assert.equal(result.stats.value.total, 6);

    assert.equal(
      result.dashboard.value[0].status,
      "fulfilled"
    );
  }
);

// ----------------------------------------------------------
// ML-09: SHARED FAILURE
// ----------------------------------------------------------

test(
  "Shared ML statistics failure reaches both subscribers",
  async (t) => {
    const backend = createMockBackend(t, {
      failStats: true,
    });

    const result = await runMlRefresh();

    assert.equal(result.stats.status, "rejected");

    assert.equal(result.stats.reason.name, "ApiError");
    assert.equal(result.stats.reason.code, "SERVER_ERROR");
    assert.equal(result.stats.reason.outcomeUnknown, false);
    assert.doesNotMatch(result.stats.reason.message, /ML statistics unavailable/);

    const parentStats = result.dashboard.value[0];

    assert.equal(parentStats.status, "rejected");

    assert.equal(parentStats.reason.name, "ApiError");
    assert.equal(parentStats.reason.code, "SERVER_ERROR");
    assert.equal(parentStats.reason.outcomeUnknown, false);
    assert.doesNotMatch(parentStats.reason.message, /ML statistics unavailable/);

    // Both subscribers share one initial attempt and one retry.
    assert.equal(
      backend.countRequests("/api/ml-alerts/stats"),
      2
    );
  }
);

// ----------------------------------------------------------
// ML-10: PARENT CANCELLATION
// ----------------------------------------------------------

test(
  "Cancelling parent ML refresh preserves child statistics",
  async (t) => {
    let fetchCount = 0;

    let resolveFetch;

    mockFetch(t, () => {
      fetchCount += 1;

      return new Promise((resolve) => {
        resolveFetch = resolve;
      });
    });

    const childController = new AbortController();

    const parentController = new AbortController();

    const child = api.mlAlertStats({
      signal: childController.signal,
    });

    const parent = fetchDashboardResource(
      "mlStats",
      {
        signal: parentController.signal,
      }
    );

    const parentRejected = assert.rejects(
      parent,
      {
        name: "AbortError",
      }
    );

    try {
      parentController.abort();

      await parentRejected;

      assert.equal(fetchCount, 1);

      resolveFetch(
        createResponse({
          total: 6,
          unassessed: 6,
        })
      );

      const childResult = await child;

      assert.equal(childResult.total, 6);
    } finally {
      resolveFetch?.(
        createResponse({
          total: 6,
        })
      );
    }
  }
);

// ----------------------------------------------------------
// ML-11: CHILD CANCELLATION
// ----------------------------------------------------------

test(
  "Cancelling child ML refresh preserves parent statistics",
  async (t) => {
    let fetchCount = 0;

    let resolveFetch;

    mockFetch(t, () => {
      fetchCount += 1;

      return new Promise((resolve) => {
        resolveFetch = resolve;
      });
    });

    const childController = new AbortController();

    const parentController = new AbortController();

    const child = api.mlAlertStats({
      signal: childController.signal,
    });

    const parent = fetchDashboardResource(
      "mlStats",
      {
        signal: parentController.signal,
      }
    );

    const childRejected = assert.rejects(
      child,
      {
        name: "AbortError",
      }
    );

    try {
      childController.abort();

      await childRejected;

      assert.equal(fetchCount, 1);

      resolveFetch(
        createResponse({
          total: 6,
          unassessed: 6,
        })
      );

      const parentResult = await parent;

      assert.equal(parentResult.total, 6);
    } finally {
      resolveFetch?.(
        createResponse({
          total: 6,
        })
      );
    }
  }
);

// ----------------------------------------------------------
// ML-12: FRESH STATISTICS AFTER REPEATED ANALYSIS
// ----------------------------------------------------------

test(
  "Repeated ML analyses retrieve fresh statistics",
  async (t) => {
    const backend = createMockBackend(t);

    const first = await runMlRefresh();

    const second = await runMlRefresh();

    assert.equal(first.stats.value.total, 6);

    assert.equal(second.stats.value.total, 8);

    assert.equal(
      backend.getAnalysisRuns(),
      2
    );

    assert.equal(
      backend.countRequests("/api/ml-alerts/stats"),
      2
    );

    assert.equal(
      backend.getReadRequests().length,
      4
    );

    assert.equal(
      backend.requests.length,
      6
    );
  }
);