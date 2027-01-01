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

function createMockBackend(t, options = {}) {
  const requests = [];

  let currentStatus = "OPEN";

  mockFetch(t, async (url, requestOptions = {}) => {
    const method = (
      requestOptions.method || "GET"
    ).toUpperCase();

    requests.push({
      url,
      method,
    });

    // Alert acknowledgement.
    if (
      method === "POST" &&
      url === "/api/alerts/1/acknowledge"
    ) {
      if (options.failMutation) {
        return createResponse(
          { detail: "Mutation failed." },
          500
        );
      }

      currentStatus = "ACKNOWLEDGED";

      return createResponse({
        alert_id: 1,
        status: currentStatus,
      });
    }

    // Alert resolution.
    if (
      method === "POST" &&
      url === "/api/alerts/1/resolve"
    ) {
      currentStatus = "RESOLVED";

      return createResponse({
        alert_id: 1,
        status: currentStatus,
      });
    }

    // Individual alert details.
    if (url === "/api/alerts/1") {
      if (options.failDetails) {
        return createResponse(
          { detail: "Details unavailable." },
          503
        );
      }

      return createResponse({
        id: 1,
        status: currentStatus,
        severity: "HIGH",
      });
    }

    // Shared global alert statistics.
    if (url === "/api/alerts/stats") {
      if (options.failStats) {
        return createResponse(
          { detail: "Statistics unavailable." },
          503
        );
      }

      return createResponse({
        total: 1,
        open: currentStatus === "OPEN" ? 1 : 0,
        acknowledged:
          currentStatus === "ACKNOWLEDGED" ? 1 : 0,
        resolved:
          currentStatus === "RESOLVED" ? 1 : 0,
      });
    }

    // Dashboard recent alerts.
    if (url === "/api/alerts?limit=10") {
      if (options.failDashboardAlerts) {
        return createResponse(
          { detail: "Dashboard alerts unavailable." },
          503
        );
      }

      return createResponse({
        alerts: [
          {
            id: 1,
            status: currentStatus,
          },
        ],
      });
    }

    // Filtered Security Alerts list.
    if (url.startsWith("/api/alerts?")) {
      if (options.failList) {
        return createResponse(
          { detail: "Alert list unavailable." },
          503
        );
      }

      return createResponse({
        alerts: [
          {
            id: 1,
            status: currentStatus,
          },
        ],
      });
    }

    throw new Error(
      `Unexpected request: ${method} ${url}`
    );
  });

  return {
    requests,

    getStatus() {
      return currentStatus;
    },

    countRequests(url, method = "GET") {
      return requests.filter(
        (request) =>
          request.url === url &&
          request.method === method
      ).length;
    },

    getReadRequests() {
      return requests.filter(
        (request) => request.method === "GET"
      );
    },
  };
}

// Reproduce the concurrent API request pattern used by
// AlertManagement and the parent dashboard.
//
// This helper tests the API workflow, not React rendering.

async function runSecurityRefresh(action) {
  let mutation;

  if (action === "acknowledge") {
    mutation = await api.acknowledgeAlert(1);
  } else if (action === "resolve") {
    mutation = await api.resolveAlert(1);
  } else {
    throw new Error("Unsupported action.");
  }

  const detailsController = new AbortController();
  const listController = new AbortController();
  const dashboardController = new AbortController();

  const detailsPromise = api.alertById(1, {
    signal: detailsController.signal,
  });

  const listPromise = Promise.allSettled([
    api.listAlerts({
      limit: 11,
      offset: 0,
      signal: listController.signal,
    }),

    api.alertStats({
      signal: listController.signal,
    }),
  ]);

  const dashboardPromise = Promise.allSettled(
    REFRESH_GROUPS.SECURITY.map((resource) =>
      fetchDashboardResource(resource, {
        signal: dashboardController.signal,
      })
    )
  );

  const [details, list, dashboard] =
    await Promise.allSettled([
      detailsPromise,
      listPromise,
      dashboardPromise,
    ]);

  return {
    mutation,
    details,
    list,
    dashboard,
  };
}

// ============================================================
// REQUEST OPTIMIZATION TESTS
// ============================================================

test(
  "Acknowledgement uses four physical follow-up GET requests",
  async (t) => {
    const backend = createMockBackend(t);

    const result =
      await runSecurityRefresh("acknowledge");

    assert.equal(
      result.mutation.status,
      "ACKNOWLEDGED"
    );

    assert.equal(
      backend.getReadRequests().length,
      4
    );

    assert.equal(backend.requests.length, 5);
  }
);

test(
  "Resolution uses four physical follow-up GET requests",
  async (t) => {
    const backend = createMockBackend(t);

    const result =
      await runSecurityRefresh("resolve");

    assert.equal(
      result.mutation.status,
      "RESOLVED"
    );

    assert.equal(
      backend.getReadRequests().length,
      4
    );

    assert.equal(backend.requests.length, 5);
  }
);

test(
  "Child and dashboard share one statistics request",
  async (t) => {
    const backend = createMockBackend(t);

    const result =
      await runSecurityRefresh("acknowledge");

    assert.equal(
      backend.countRequests("/api/alerts/stats"),
      1
    );

    assert.deepEqual(
      result.list.value[1].value,
      result.dashboard.value[0].value
    );
  }
);

test(
  "Security refresh does not request unrelated resources",
  async (t) => {
    const backend = createMockBackend(t);

    await runSecurityRefresh("acknowledge");

    assert.equal(
      backend.countRequests("/api/health"),
      0
    );

    assert.equal(
      backend.countRequests("/api/incidents"),
      0
    );

    assert.equal(
      backend.countRequests("/api/ml-alerts/stats"),
      0
    );
  }
);

test(
  "Filtered and recent alert requests remain independent",
  async (t) => {
    const backend = createMockBackend(t);

    await runSecurityRefresh("acknowledge");

    assert.equal(
      backend.countRequests(
        "/api/alerts?limit=11&offset=0"
      ),
      1
    );

    assert.equal(
      backend.countRequests(
        "/api/alerts?limit=10"
      ),
      1
    );
  }
);

// ============================================================
// MUTATION CONSISTENCY TESTS
// ============================================================

test(
  "All refreshed resources reflect acknowledged status",
  async (t) => {
    createMockBackend(t);

    const result =
      await runSecurityRefresh("acknowledge");

    assert.equal(
      result.details.value.status,
      "ACKNOWLEDGED"
    );

    assert.equal(
      result.list.value[0].value.alerts[0].status,
      "ACKNOWLEDGED"
    );

    assert.equal(
      result.list.value[1].value.acknowledged,
      1
    );

    assert.equal(
      result.dashboard.value[1].value.alerts[0].status,
      "ACKNOWLEDGED"
    );
  }
);

test(
  "All refreshed resources reflect resolved status",
  async (t) => {
    createMockBackend(t);

    const result =
      await runSecurityRefresh("resolve");

    assert.equal(
      result.details.value.status,
      "RESOLVED"
    );

    assert.equal(
      result.list.value[0].value.alerts[0].status,
      "RESOLVED"
    );

    assert.equal(
      result.list.value[1].value.resolved,
      1
    );

    assert.equal(
      result.dashboard.value[1].value.alerts[0].status,
      "RESOLVED"
    );
  }
);

test(
  "Failed mutation does not trigger follow-up refreshes",
  async (t) => {
    const backend = createMockBackend(t, {
      failMutation: true,
    });

    await assert.rejects(
      runSecurityRefresh("acknowledge"),
      { name: "ApiError", code: "SERVER_ERROR", retryable: false, outcomeUnknown: true }
    );

    assert.equal(
      backend.getReadRequests().length,
      0
    );

    assert.equal(
      backend.getStatus(),
      "OPEN"
    );
  }
);

// ============================================================
// PARTIAL FAILURE TESTS
// ============================================================

test(
  "Detail refresh failure preserves mutation success",
  async (t) => {
    const backend = createMockBackend(t, {
      failDetails: true,
    });

    const result =
      await runSecurityRefresh("acknowledge");

    assert.equal(
      result.mutation.status,
      "ACKNOWLEDGED"
    );

    assert.equal(
      result.details.status,
      "rejected"
    );

    assert.equal(
      result.list.value[0].status,
      "fulfilled"
    );

    assert.equal(
      backend.getStatus(),
      "ACKNOWLEDGED"
    );
  }
);

test(
  "List refresh failure does not discard statistics",
  async (t) => {
    createMockBackend(t, {
      failList: true,
    });

    const result =
      await runSecurityRefresh("acknowledge");

    assert.equal(
      result.list.value[0].status,
      "rejected"
    );

    assert.equal(
      result.list.value[1].status,
      "fulfilled"
    );

    assert.equal(
      result.details.status,
      "fulfilled"
    );

    assert.equal(
      result.mutation.status,
      "ACKNOWLEDGED"
    );
  }
);

test(
  "Shared statistics failure reaches both subscribers",
  async (t) => {
    const backend = createMockBackend(t, {
      failStats: true,
    });

    const result =
      await runSecurityRefresh("acknowledge");

    assert.equal(
      result.list.value[1].status,
      "rejected"
    );

    assert.equal(
      result.dashboard.value[0].status,
      "rejected"
    );

    assert.equal(
      result.list.value[0].status,
      "fulfilled"
    );

    // Both subscribers share one initial attempt and one retry.
    assert.equal(
      backend.countRequests("/api/alerts/stats"),
      2
    );

    assert.equal(
      result.mutation.status,
      "ACKNOWLEDGED"
    );
  }
);

test(
  "Dashboard refresh failure preserves child results",
  async (t) => {
    createMockBackend(t, {
      failDashboardAlerts: true,
    });

    const result =
      await runSecurityRefresh("resolve");

    assert.equal(
      result.dashboard.value[1].status,
      "rejected"
    );

    assert.equal(
      result.details.status,
      "fulfilled"
    );

    assert.equal(
      result.list.value[0].status,
      "fulfilled"
    );

    assert.equal(
      result.mutation.status,
      "RESOLVED"
    );
  }
);