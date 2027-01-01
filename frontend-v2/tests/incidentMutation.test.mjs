// BEGIN LEGACY AUTHENTICATED TEST ENVIRONMENT
// Synthetic credential for mocked HTTP requests only.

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
import { readFileSync } from "node:fs";
import { runInNewContext } from "node:vm";

import { api, isAbortError } from "../src/api.js";

import {
  presentError,
  presentMutationFailure,
  presentRefreshFailure,
  formatErrorMessage,
} from "../src/errorPresentation.js";

import {
  DASHBOARD_RESOURCES,
  REFRESH_GROUPS,
  normalizeResources,
  fetchDashboardResource,
  mergeDashboardData,
} from "../src/dashboardResources.js";

// ============================================================
// EXTRACT ACTUAL PRODUCTION FUNCTIONS
// ============================================================

const appSource = readFileSync(
  new URL("../src/App.jsx", import.meta.url),
  "utf8"
).replace(/\r\n/g, "\n");

function extractSection(startMarker, endMarker) {
  const start = appSource.indexOf(startMarker);
  const end = appSource.indexOf(endMarker, start + 1);

  assert.ok(start >= 0, `Missing marker: ${startMarker}`);
  assert.ok(end > start, `Missing marker: ${endMarker}`);

  assert.equal(
    appSource.indexOf(startMarker, start + 1),
    -1,
    "Duplicate start marker"
  );

  return appSource.slice(start, end);
}

const refreshSource = extractSection(
  "  const refreshDashboard = useCallback(",
  "  // Refresh only resources affected by security alert mutations."
);

const mutationSource = extractSection(
  "  // Update incident status through the backend API",
  "  const resourceLabels = {"
);

// ============================================================
// TEST HELPERS
// ============================================================

function deferred() {
  let resolve;
  let reject;

  const promise = new Promise((res, rej) => {
    resolve = res;
    reject = rej;
  });

  return { promise, resolve, reject };
}

function jsonResponse(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json",
    },
  });
}

function createIncident(
  id = "INC-001",
  status = "OPEN"
) {
  return {
    incident_id: id,
    source_ip: "192.168.1.10",
    severity: "HIGH",
    status,
    alerts: [],
    summary: "Test incident",
    recommended_action: "Investigate the source.",
  };
}

function createInitialData() {
  return {
    health: {
      status: "healthy",
    },

    alertStats: {
      total: 8,
      open: 6,
      resolved: 2,
    },

    alerts: {
      alerts: [{ id: 1 }],
    },

    incidents: {
      total: 2,
      incidents: [
        createIncident("INC-001"),
        createIncident("INC-002"),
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

function createBackend(t, options = {}) {
  const originalFetch = globalThis.fetch;

  const requests = [];

  const serverIncidents = new Map([
    ["INC-001", createIncident("INC-001")],
    ["INC-002", createIncident("INC-002")],
  ]);

  let patchCount = 0;
  let incidentReadCount = 0;

  function snapshot() {
    return {
      total: serverIncidents.size,

      incidents: [...serverIncidents.values()].map(
        (incident) => ({ ...incident })
      ),
    };
  }

  globalThis.fetch = async (
    url,
    requestOptions = {}
  ) => {
    const method = (
      requestOptions.method || "GET"
    ).toUpperCase();

    const request = {
      url,
      method,
      signal: requestOptions.signal,
      body: requestOptions.body,
    };

    requests.push(request);

    // --------------------------------------------------------
    // INCIDENT STATUS MUTATION
    // --------------------------------------------------------

    if (
      method === "PATCH" &&
      url.startsWith("/api/incidents/") &&
      url.endsWith("/status")
    ) {
      patchCount += 1;

      const id = decodeURIComponent(
        url.split("/")[3]
      );

      const { status } = JSON.parse(
        requestOptions.body
      );

      if (options.patchGate) {
        await options.patchGate.promise;
      }

      if (options.failPatch) {
        return jsonResponse(
          {
            detail: "Incident update failed.",
          },
          500
        );
      }

      const updatedIncident = {
        ...serverIncidents.get(id),

        status:
          options.returnedStatus || status,
      };

      serverIncidents.set(
        id,
        updatedIncident
      );

      if (options.failAfterCommit) {
        throw new TypeError(
          "Connection lost after commit"
        );
      }

      if (options.invalidResponse) {
        return jsonResponse({
          incident: {
            ...updatedIncident,
            incident_id: "WRONG-ID",
          },
        });
      }

      return jsonResponse({
        message: "Incident updated.",
        incident: updatedIncident,
      });
    }

    // --------------------------------------------------------
    // INCIDENT LIST
    // --------------------------------------------------------

    if (
      method === "GET" &&
      url === "/api/incidents"
    ) {
      incidentReadCount += 1;

      // Capture the response before any artificial delay.
      const captured = snapshot();

      const gate =
        options.incidentReadGates?.[
          incidentReadCount - 1
        ];

      if (gate) {
        // Deliberately ignore abort here to simulate a
        // transport that returns a late response.
        await gate.promise;
      }

      if (options.failIncidentRead) {
        return jsonResponse(
          {
            detail: "Incidents unavailable.",
          },
          503
        );
      }

      return jsonResponse(captured);
    }

    // --------------------------------------------------------
    // UNRELATED HEALTH RESOURCE
    // --------------------------------------------------------

    if (
      method === "GET" &&
      url === "/api/health"
    ) {
      if (options.healthGate) {
        await options.healthGate.promise;
      }

      return jsonResponse({
        status: "healthy",
        refreshed: true,
      });
    }

    throw new Error(
      `Unexpected request: ${method} ${url}`
    );
  };

  t.after(() => {
    globalThis.fetch = originalFetch;
  });

  return {
    requests,

    get patchCount() {
      return patchCount;
    },

    get incidentReadCount() {
      return incidentReadCount;
    },

    addIncident(id) {
      serverIncidents.set(
        id,
        createIncident(id)
      );
    },

    getStatus(id) {
      return serverIncidents.get(id)?.status;
    },
  };
}

// ============================================================
// EXECUTE ACTUAL APP.JSX HANDLERS
// ============================================================

function createHarness() {
  const state = {
    data: createInitialData(),
    resourceFailures: {},
    updatingId: null,
    error: "",
    warning: "",
    success: "",
    writes: 0,
  };

  const mountedRef = {
    current: true,
  };

  const lockRef = {
    current: false,
  };

  const interruptedRef = {
    current: false,
  };

  const controllersRef = {
    current: new Map(),
  };

  function writeState(key, value) {
    state.writes += 1;

    state[key] =
      typeof value === "function"
        ? value(state[key])
        : value;
  }

  const context = {
    api,
    isAbortError,
    AbortController,
    presentError,
    presentMutationFailure,
    presentRefreshFailure,
    formatErrorMessage,

    DASHBOARD_RESOURCES,
    REFRESH_GROUPS,
    normalizeResources,
    fetchDashboardResource,
    mergeDashboardData,

    useCallback: (callback) => callback,

    dashboardMountedRef: mountedRef,

    dashboardControllersRef: controllersRef,

    incidentMutationLockRef: lockRef,

    incidentRefreshInterruptedRef:
      interruptedRef,

    setData: (value) =>
      writeState("data", value),

    setResourceFailures: (value) =>
      writeState("resourceFailures", value),

    setIncidentUpdatingId: (value) =>
      writeState("updatingId", value),

    setIncidentError: (value) =>
      writeState("error", value),

    setIncidentWarning: (value) =>
      writeState("warning", value),

    setIncidentSuccess: (value) =>
      writeState("success", value),
  };

  Object.defineProperty(context, "data", {
    get: () => state.data,
  });

  Object.defineProperty(context, "resourceFailures", {
    get: () => state.resourceFailures,
  });

  const handlers = runInNewContext(
    `
      ${refreshSource}

      ${mutationSource}

      ({
        refreshDashboard,
        handleIncidentStatusChange
      });
    `,
    context,
    {
      filename: "App.jsx.extracted-handlers",
    }
  );

  return {
    state,
    mountedRef,
    lockRef,
    controllersRef,

    refresh: handlers.refreshDashboard,

    mutate:
      handlers.handleIncidentStatusChange,

    getIncident(id = "INC-001") {
      return state.data.incidents.incidents.find(
        (incident) =>
          incident.incident_id === id
      );
    },

    unmount() {
      mountedRef.current = false;

      const controllers = [
        ...controllersRef.current.values(),
      ];

      controllersRef.current.clear();

      for (const controller of controllers) {
        controller.abort();
      }
    },
  };
}

// ============================================================
// INC-T01: ISOLATED MUTATION
// ============================================================

test(
  "Successful incident update sends exactly one PATCH",
  async (t) => {
    const backend = createBackend(t);
    const app = createHarness();

    await app.mutate(
      "INC-001",
      "RESOLVED"
    );

    assert.equal(backend.patchCount, 1);
    assert.equal(backend.incidentReadCount, 0);
    assert.equal(backend.requests.length, 1);

    assert.equal(
      app.getIncident().status,
      "RESOLVED"
    );

    assert.equal(app.lockRef.current, false);
    assert.equal(app.state.updatingId, null);
  }
);

// ============================================================
// INC-T02: PATCH CONTRACT
// ============================================================

test(
  "Incident mutation uses the correct endpoint and body",
  async (t) => {
    const backend = createBackend(t);
    const app = createHarness();

    await app.mutate(
      "INC-001",
      "INVESTIGATING"
    );

    const request = backend.requests[0];

    assert.equal(request.method, "PATCH");

    assert.equal(
      request.url,
      "/api/incidents/INC-001/status"
    );

    assert.deepEqual(
      JSON.parse(request.body),
      {
        status: "INVESTIGATING",
      }
    );
  }
);

// ============================================================
// INC-T03: AUTHORITATIVE RESPONSE
// ============================================================

test(
  "Incident state uses the authoritative backend status",
  async (t) => {
    createBackend(t, {
      returnedStatus: "INVESTIGATING",
    });

    const app = createHarness();

    await app.mutate(
      "INC-001",
      "RESOLVED"
    );

    assert.equal(
      app.getIncident().status,
      "INVESTIGATING"
    );

    assert.match(
      app.state.success,
      /INVESTIGATING/
    );
  }
);

// ============================================================
// INC-T04: RESOURCE ISOLATION
// ============================================================

test(
  "Incident mutation preserves unrelated dashboard resources",
  async (t) => {
    createBackend(t);

    const app = createHarness();
    const previous = app.state.data;

    await app.mutate(
      "INC-001",
      "RESOLVED"
    );

    for (const resource of [
      "health",
      "alertStats",
      "alerts",
      "mlStats",
    ]) {
      assert.strictEqual(
        app.state.data[resource],
        previous[resource]
      );
    }

    assert.equal(
      app.getIncident("INC-002").status,
      "OPEN"
    );

    assert.equal(
      app.state.data.incidents.total,
      2
    );
  }
);

// ============================================================
// INC-T05: SAME STATUS
// ============================================================

test(
  "Same-status incident mutation is ignored",
  async (t) => {
    const backend = createBackend(t);
    const app = createHarness();

    await app.mutate(
      "INC-001",
      "OPEN"
    );

    assert.equal(backend.requests.length, 0);
    assert.equal(app.lockRef.current, false);
  }
);

// ============================================================
// INC-T06: INVALID STATUS
// ============================================================

test(
  "Invalid incident status is rejected before HTTP request",
  async (t) => {
    const backend = createBackend(t);
    const app = createHarness();

    await app.mutate(
      "INC-001",
      "INVALID"
    );

    assert.equal(backend.requests.length, 0);

    assert.match(
      app.state.error,
      /Invalid incident ID or status/
    );
  }
);

// ============================================================
// INC-T07: UNKNOWN INCIDENT
// ============================================================

test(
  "Unknown incident is rejected before HTTP request",
  async (t) => {
    const backend = createBackend(t);
    const app = createHarness();

    await app.mutate(
      "INC-UNKNOWN",
      "RESOLVED"
    );

    assert.equal(backend.requests.length, 0);

    assert.match(
      app.state.error,
      /no longer available/
    );
  }
);

// ============================================================
// INC-T08: DUPLICATE MUTATION
// ============================================================

test(
  "Duplicate incident mutations are prevented",
  async (t) => {
    const patchGate = deferred();

    const backend = createBackend(t, {
      patchGate,
    });

    const app = createHarness();

    const first = app.mutate(
      "INC-001",
      "RESOLVED"
    );

    assert.equal(app.lockRef.current, true);

    await app.mutate(
      "INC-001",
      "RESOLVED"
    );

    assert.equal(backend.patchCount, 1);

    patchGate.resolve();

    await first;

    assert.equal(backend.patchCount, 1);
    assert.equal(app.lockRef.current, false);
  }
);

// ============================================================
// INC-T09: DIFFERENT INCIDENT CONCURRENCY
// ============================================================

test(
  "Concurrent mutation of another incident is prevented",
  async (t) => {
    const patchGate = deferred();

    const backend = createBackend(t, {
      patchGate,
    });

    const app = createHarness();

    const first = app.mutate(
      "INC-001",
      "RESOLVED"
    );

    await app.mutate(
      "INC-002",
      "INVESTIGATING"
    );

    assert.equal(backend.patchCount, 1);

    patchGate.resolve();

    await first;

    assert.equal(
      app.getIncident("INC-002").status,
      "OPEN"
    );

    assert.equal(app.lockRef.current, false);
  }
);

// ============================================================
// INC-T10: READ STARTED BEFORE MUTATION
// ============================================================

test(
  "Incident read started before mutation cannot overwrite updated state",
  async (t) => {
    const readGate = deferred();

    const backend = createBackend(t, {
      incidentReadGates: [readGate],
    });

    const app = createHarness();

    const oldRefresh = app.refresh(
      REFRESH_GROUPS.INCIDENTS
    );

    const oldRequest = backend.requests[0];

    await app.mutate(
      "INC-001",
      "RESOLVED"
    );

    assert.equal(
      oldRequest.signal.aborted,
      true
    );

    assert.equal(
      backend.incidentReadCount,
      2
    );

    readGate.resolve();

    const oldResult = await oldRefresh;

    assert.ok(
      oldResult.cancelled.includes(
        "incidents"
      )
    );

    assert.equal(
      app.getIncident().status,
      "RESOLVED"
    );
  }
);

// ============================================================
// INC-T11: READ STARTED DURING MUTATION
// ============================================================

test(
  "Incident read started during mutation is reconciled safely",
  async (t) => {
    const patchGate = deferred();
    const readGate = deferred();

    const backend = createBackend(t, {
      patchGate,
      incidentReadGates: [readGate],
    });

    const app = createHarness();

    const mutation = app.mutate(
      "INC-001",
      "RESOLVED"
    );

    const overlappingRefresh =
      app.refresh(
        REFRESH_GROUPS.INCIDENTS
      );

    const oldRead = backend.requests.find(
      (request) =>
        request.method === "GET"
    );

    // Simulate an incident created by another operation.
    backend.addIncident("INC-003");

    patchGate.resolve();

    await mutation;

    assert.equal(
      oldRead.signal.aborted,
      true
    );

    readGate.resolve();

    await overlappingRefresh;

    assert.equal(
      app.getIncident().status,
      "RESOLVED"
    );

    assert.ok(
      app.getIncident("INC-003")
    );

    assert.equal(
      app.state.data.incidents.total,
      3
    );

    assert.equal(
      backend.incidentReadCount,
      2
    );
  }
);

// ============================================================
// INC-T12: UNRELATED REQUEST PROTECTION
// ============================================================

test(
  "Incident mutation does not cancel unrelated pending reads",
  async (t) => {
    const healthGate = deferred();

    const backend = createBackend(t, {
      healthGate,
    });

    const app = createHarness();

    const healthRefresh = app.refresh([
      "health",
    ]);

    const healthRequest =
      backend.requests[0];

    await app.mutate(
      "INC-001",
      "RESOLVED"
    );

    assert.equal(
      healthRequest.signal.aborted,
      false
    );

    healthGate.resolve();

    await healthRefresh;

    assert.equal(
      app.state.data.health.refreshed,
      true
    );

    assert.equal(
      app.getIncident().status,
      "RESOLVED"
    );
  }
);

// ============================================================
// INC-T13: UNCERTAIN MUTATION OUTCOME
// ============================================================

test(
  "Connection failure after commit triggers targeted reconciliation",
  async (t) => {
    const backend = createBackend(t, {
      failAfterCommit: true,
    });

    const app = createHarness();

    await app.mutate(
      "INC-001",
      "RESOLVED"
    );

    assert.equal(backend.patchCount, 1);
    assert.equal(backend.incidentReadCount, 1);

    assert.equal(
      app.getIncident().status,
      "RESOLVED"
    );

    assert.match(
      app.state.warning,
      /Operation could not be confirmed/
    );

    assert.match(
      app.state.warning,
      /The operation may have completed on the server/
    );

    assert.match(
      app.state.warning,
      /Verify the current state before submitting the operation again/
    );

    assert.equal(app.state.error, "");
    assert.equal(app.state.success, "");

    assert.equal(app.lockRef.current, false);
  }
);

// ============================================================
// INC-T14: INVALID BACKEND RESPONSE
// ============================================================

test(
  "Invalid mutation response triggers incident reconciliation",
  async (t) => {
    const backend = createBackend(t, {
      invalidResponse: true,
    });

    const app = createHarness();

    await app.mutate(
      "INC-001",
      "RESOLVED"
    );

    assert.equal(backend.patchCount, 1);
    assert.equal(backend.incidentReadCount, 1);

    assert.match(
      app.state.warning,
      /unexpected incident response/
    );

    assert.equal(
      app.getIncident().status,
      "RESOLVED"
    );

    assert.equal(
      app.getIncident("WRONG-ID"),
      undefined
    );
  }
);

// ============================================================
// INC-T15: RECONCILIATION FAILURE
// ============================================================

test(
  "Reconciliation failure preserves successful mutation state",
  async (t) => {
    const readGate = deferred();

    const backend = createBackend(t, {
      incidentReadGates: [readGate],
      failIncidentRead: true,
    });

    const app = createHarness();

    const oldRefresh = app.refresh(
      REFRESH_GROUPS.INCIDENTS
    );

    await app.mutate(
      "INC-001",
      "RESOLVED"
    );

    readGate.resolve();

    await oldRefresh;

    assert.equal(backend.patchCount, 1);

    assert.equal(
      app.getIncident().status,
      "RESOLVED"
    );

    assert.match(
      app.state.success,
      /updated to RESOLVED/
    );

    assert.match(
      app.state.warning,
      /The operation succeeded, but some affected resources could not be refreshed/
    );

    assert.equal(app.state.error, "");

    assert.match(
      app.state.warning,
      /without repeating the completed operation/
    );

    assert.equal(app.lockRef.current, false);
  }
);

// ============================================================
// INC-T16: LOCK RELEASE AFTER FAILURE
// ============================================================

test(
  "Failed mutation releases lock and allows another attempt",
  async (t) => {
    const backend = createBackend(t, {
      failPatch: true,
    });

    const app = createHarness();

    await app.mutate(
      "INC-001",
      "RESOLVED"
    );

    assert.equal(app.lockRef.current, false);
    assert.equal(app.state.updatingId, null);

    assert.equal(
      app.getIncident().status,
      "OPEN"
    );

    await app.mutate(
      "INC-001",
      "INVESTIGATING"
    );

    assert.equal(backend.patchCount, 2);
    assert.equal(backend.incidentReadCount, 2);
    assert.equal(app.lockRef.current, false);
  }
);

// ============================================================
// INC-T17: UNMOUNT PROTECTION
// ============================================================

test(
  "Unmounted application does not receive mutation state updates",
  async (t) => {
    const patchGate = deferred();

    const backend = createBackend(t, {
      patchGate,
    });

    const app = createHarness();

    const mutation = app.mutate(
      "INC-001",
      "RESOLVED"
    );

    app.unmount();

    const writesBeforeCompletion =
      app.state.writes;

    patchGate.resolve();

    await mutation;

    assert.equal(
      app.state.writes,
      writesBeforeCompletion
    );

    assert.equal(app.lockRef.current, false);

    assert.equal(
      backend.getStatus("INC-001"),
      "RESOLVED"
    );

    assert.equal(
      backend.incidentReadCount,
      0
    );
  }
);

// ============================================================
// INC-T18: SUPERSEDED RECONCILIATION
// ============================================================

test(
  "Superseded reconciliation cannot overwrite a newer incident refresh",
  async (t) => {
    const firstReadGate = deferred();
    const reconciliationGate = deferred();

    const backend = createBackend(t, {
      incidentReadGates: [
        firstReadGate,
        reconciliationGate,
      ],
    });

    const app = createHarness();

    const oldRefresh = app.refresh(
      REFRESH_GROUPS.INCIDENTS
    );

    const mutation = app.mutate(
      "INC-001",
      "RESOLVED"
    );

    // Wait until reconciliation has started.
    for (
      let attempt = 0;
      attempt < 100 &&
      backend.incidentReadCount < 2;
      attempt += 1
    ) {
      await new Promise((resolve) =>
        setImmediate(resolve)
      );
    }

    assert.equal(
      backend.incidentReadCount,
      2
    );

    // Simulate a newly created incident after reconciliation
    // captured its response.
    backend.addIncident("INC-003");

    const newerRefresh = app.refresh(
      REFRESH_GROUPS.INCIDENTS
    );

    await newerRefresh;

    firstReadGate.resolve();
    reconciliationGate.resolve();

    await oldRefresh;
    await mutation;

    assert.equal(
      app.getIncident().status,
      "RESOLVED"
    );

    assert.ok(
      app.getIncident("INC-003")
    );

    assert.equal(
      app.state.data.incidents.total,
      3
    );

    assert.equal(backend.patchCount, 1);
    assert.equal(backend.incidentReadCount, 3);
    assert.equal(app.lockRef.current, false);
  }
);