import { getCapabilities } from "../src/permissions.js";

import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createHash } from "node:crypto";

import {
  presentError,
  presentMutationFailure,
  presentRefreshFailure,
  formatErrorMessage,
} from "../src/errorPresentation.js";

// ========================================
// SOURCE INTEGRITY AND HANDLER EXTRACTION
// ========================================

const source = readFileSync(
  new URL(
    "../src/components/AlertManagement.jsx",
    import.meta.url
  )
);

const expectedHash =
  "8F9432CF0275ACDBDEE9471C25A6234B062FF0054CC0A1AA36B6307D38C8AA46";

const actualHash = createHash("sha256")
  .update(source)
  .digest("hex")
  .toUpperCase();

assert.equal(
  actualHash,
  expectedHash,
  "Security Alerts source changed. Review the test harness."
);

const componentSource = source
  .toString("utf8")
  .replace(/\r\n/g, "\n");

const startMarker =
  "export default function AlertManagement({ onAlertUpdated }) {";

const endMarker =
  '  return (\n    <div className="alert-management">';

const start = componentSource.indexOf(startMarker);
const end = componentSource.indexOf(endMarker);

assert.ok(start >= 0);
assert.ok(end > start);

const handlerSource = componentSource.slice(
  start + startMarker.length,
  end
);

// Execute actual component logic without JSX.

const createComponent = new Function(
  "usePermissions",
  "useState",
  "useRef",
  "useEffect",
  "useCallback",
  "api",
  "isAbortError",
  "presentError",
  "presentMutationFailure",
  "presentRefreshFailure",
  "formatErrorMessage",
  "onAlertUpdated",
  "PAGE_SIZE",
  `
    ${handlerSource}

    return {
      loadAlerts,
      handleViewAlert,
      handleAlertAction,
      handleSearch,
      handleResetFilters,

      mountedRef,
      listControllerRef,
      detailControllerRef,
      mutationLockRef,

      alerts,
      stats,
      resourceFailures,
      loadedQuery,
      currentQuery,
      hasLoadedAlerts,
      hasNextPage,

      severity,
      status,
      sourceIp,
      appliedSourceIp,
      page,

      selectedAlert,
      loading,
      detailsLoading,
      updating,
      error,
      success,
      mutationWarning,
      resourcePresentation,

      setSeverity,
      setStatus,
      setSourceIp,
      setAppliedSourceIp,
      setPage,
      setSelectedAlert,
      setLoading,
      setDetailsLoading,
      setUpdating,
    };
  `
);

// ========================================
// TEST FIXTURES
// ========================================

const SECRET = "PRIVATE_INTERNAL_ERROR_123";

const sampleAlert = {
  id: 7,
  status: "OPEN",
  severity: "HIGH",
  source_ip: "192.168.1.10",
  rule: "Multiple Failed Logins",
  attempts: 5,
};

const sampleStats = {
  total: 12,
  open: 8,
  acknowledged: 2,
  resolved: 2,
};

function makeRecords(count) {
  return Array.from(
    { length: count },
    (_, index) => ({
      ...sampleAlert,
      id: index + 1,
    })
  );
}

function failure() {
  return new Error(SECRET);
}

function abortError() {
  return new DOMException(
    "Request aborted",
    "AbortError"
  );
}

function deferred() {
  let resolve;
  let reject;

  const promise = new Promise((res, rej) => {
    resolve = res;
    reject = rej;
  });

  return { promise, resolve, reject };
}

// ========================================
// SIMULATED COMPONENT HARNESS
// ========================================

function createHarness(overrides = {}) {
  const state = [];
  const refs = [];
  const effects = [];

  let stateIndex = 0;
  let refIndex = 0;

  const calls = [];

  const implementations = {
    listAlerts: async () => ({
      alerts: makeRecords(3),
    }),

    alertStats: async () => ({
      ...sampleStats,
    }),

    alertById: async (id) => ({
      ...sampleAlert,
      id,
    }),

    acknowledgeAlert: async (id) => ({
      alert_id: id,
      status: "ACKNOWLEDGED",
    }),

    resolveAlert: async (id) => ({
      alert_id: id,
      status: "RESOLVED",
    }),

    onAlertUpdated: async () => undefined,

    ...overrides,
  };

  function invoke(name, ...args) {
    calls.push({ name, args });

    return implementations[name](...args);
  }

  const mockApi = {
    listAlerts: (...args) =>
      invoke("listAlerts", ...args),

    alertStats: (...args) =>
      invoke("alertStats", ...args),

    alertById: (...args) =>
      invoke("alertById", ...args),

    acknowledgeAlert: (...args) =>
      invoke("acknowledgeAlert", ...args),

    resolveAlert: (...args) =>
      invoke("resolveAlert", ...args),
  };

  function useState(initial) {
    const index = stateIndex++;

    if (!(index in state)) {
      state[index] =
        typeof initial === "function"
          ? initial()
          : initial;
    }

    const setter = (value) => {
      state[index] =
        typeof value === "function"
          ? value(state[index])
          : value;
    };

    return [state[index], setter];
  }

  function useRef(initial) {
    const index = refIndex++;

    if (!(index in refs)) {
      refs[index] = { current: initial };
    }

    return refs[index];
  }

  function useEffect(effect) {
    effects.push(effect);
  }

  function useCallback(callback) {
    return callback;
  }

  function render() {
    stateIndex = 0;
    refIndex = 0;
    effects.length = 0;

    return createComponent(
      () => ({
        role: "ANALYST",
        ...getCapabilities("ANALYST"),
      }),
      useState,
      useRef,
      useEffect,
      useCallback,
      mockApi,
      (error) => error?.name === "AbortError",
      presentError,
      presentMutationFailure,
      presentRefreshFailure,
      formatErrorMessage,
      (...args) => invoke(
        "onAlertUpdated",
        ...args
      ),
      10
    );
  }

  const initial = render();

  // Run only the actual lifetime effect.
  // Filter-triggered effects are invoked manually
  // through loadAlerts in individual tests.

  assert.equal(effects.length, 2);

  const cleanup = effects[0]();

  initial.setLoading(false);

  return {
    render,
    calls,

    setImplementation(name, implementation) {
      implementations[name] = implementation;
    },

    count(name) {
      return calls.filter(
        (call) => call.name === name
      ).length;
    },

    unmount() {
      cleanup();
    },
  };
}

function prepareMutation(overrides = {}) {
  const harness = createHarness(overrides);

  harness.render().setSelectedAlert({
    ...sampleAlert,
  });

  return harness;
}

function assertSafe(value) {
  assert.ok(
    !JSON.stringify(value).includes(SECRET),
    "Internal error details must not reach presentation state."
  );
}

function assertMutationUnlocked(harness) {
  const current = harness.render();

  assert.equal(
    current.mutationLockRef.current,
    false
  );

  assert.equal(current.updating, false);
}

// ========================================
// CATEGORY 1
// LIST AND STATISTICS FAILURES
// 8 TESTS
// ========================================

test("SEC-T01: successful list and statistics", async () => {
  const h = createHarness();

  const result = await h.render().loadAlerts();
  const current = h.render();

  assert.equal(current.alerts.length, 3);
  assert.equal(current.stats.total, 12);
  assert.equal(current.hasLoadedAlerts, true);
  assert.deepEqual(current.resourceFailures, {});
  assert.equal(result.failed.length, 0);
  assert.equal(current.loading, false);
});

test("SEC-T02: list failure preserves successful statistics", async () => {
  const h = createHarness({
    listAlerts: async () => {
      throw failure();
    },
  });

  await h.render().loadAlerts();

  const current = h.render();

  assert.equal(current.hasLoadedAlerts, false);
  assert.equal(current.alerts.length, 0);
  assert.equal(current.stats.total, 12);
  assert.ok(current.resourceFailures.alerts);
  assert.equal(current.resourceFailures.stats, undefined);
  assert.equal(
    current.resourcePresentation.severity,
    "warning"
  );

  assertSafe(current.resourceFailures);
});

test("SEC-T03: statistics failure preserves successful list", async () => {
  const h = createHarness({
    alertStats: async () => {
      throw failure();
    },
  });

  await h.render().loadAlerts();

  const current = h.render();

  assert.equal(current.alerts.length, 3);
  assert.equal(current.stats, null);
  assert.ok(current.resourceFailures.stats);
  assert.equal(current.resourceFailures.alerts, undefined);
  assert.equal(
    current.resourcePresentation.severity,
    "warning"
  );

  assertSafe(current.resourceFailures);
});

test("SEC-T04: complete initial resource failure", async () => {
  const h = createHarness({
    listAlerts: async () => {
      throw failure();
    },

    alertStats: async () => {
      throw failure();
    },
  });

  const result = await h.render().loadAlerts();
  const current = h.render();

  assert.equal(result.failed.length, 2);
  assert.equal(current.hasLoadedAlerts, false);
  assert.equal(current.stats, null);
  assert.equal(
    current.resourcePresentation.severity,
    "error"
  );

  assertSafe(current.resourceFailures);
});

test("SEC-T05: same-query failure retains previous records", async () => {
  const h = createHarness();

  await h.render().loadAlerts();

  h.setImplementation("listAlerts", async () => {
    throw failure();
  });

  await h.render().loadAlerts();

  const current = h.render();

  assert.equal(current.alerts.length, 3);
  assert.equal(current.hasLoadedAlerts, true);
  assert.ok(current.resourceFailures.alerts);
});

test("SEC-T06: failed statistics refresh retains old statistics", async () => {
  const h = createHarness();

  await h.render().loadAlerts();

  h.setImplementation("alertStats", async () => {
    throw failure();
  });

  await h.render().loadAlerts();

  const current = h.render();

  assert.equal(current.stats.total, 12);
  assert.ok(current.resourceFailures.stats);
});

test("SEC-T07: successful recovery clears resource failures", async () => {
  const h = createHarness({
    listAlerts: async () => {
      throw failure();
    },

    alertStats: async () => {
      throw failure();
    },
  });

  await h.render().loadAlerts();

  h.setImplementation(
    "listAlerts",
    async () => ({ alerts: makeRecords(2) })
  );

  h.setImplementation(
    "alertStats",
    async () => ({ ...sampleStats })
  );

  await h.render().loadAlerts();

  const current = h.render();

  assert.deepEqual(current.resourceFailures, {});
  assert.equal(current.alerts.length, 2);
  assert.equal(
    current.resourcePresentation.silent,
    true
  );
});

test("SEC-T08: successful empty list remains distinguishable from failure", async () => {
  const h = createHarness({
    listAlerts: async () => ({
      alerts: [],
    }),
  });

  await h.render().loadAlerts();

  const current = h.render();

  assert.equal(current.alerts.length, 0);
  assert.equal(current.hasLoadedAlerts, true);
  assert.equal(current.hasNextPage, false);
  assert.equal(current.resourceFailures.alerts, undefined);

  assert.ok(
    componentSource.includes(
      ") : !hasLoadedAlerts ? ("
    )
  );

  assert.ok(
    componentSource.includes(
      "No matching alerts found"
    )
  );
});

// ========================================
// CATEGORY 2
// FILTER AND PAGINATION CONSISTENCY
// 5 TESTS
// ========================================

test("SEC-T09: changed severity hides previous-query records", async () => {
  const h = createHarness();

  await h.render().loadAlerts();

  h.render().setSeverity("LOW");

  const current = h.render();

  assert.equal(current.hasLoadedAlerts, false);
  assert.equal(current.alerts.length, 0);
  assert.equal(current.hasNextPage, false);
});

test("SEC-T10: failed new query does not expose old records", async () => {
  const h = createHarness();

  await h.render().loadAlerts();

  h.render().setStatus("RESOLVED");

  h.setImplementation("listAlerts", async () => {
    throw failure();
  });

  await h.render().loadAlerts();

  const current = h.render();

  assert.equal(current.alerts.length, 0);
  assert.equal(current.hasLoadedAlerts, false);
  assert.ok(current.resourceFailures.alerts);
});

test("SEC-T11: successful new query replaces previous records", async () => {
  const h = createHarness();

  await h.render().loadAlerts();

  h.render().setSeverity("LOW");

  h.setImplementation(
    "listAlerts",
    async () => ({
      alerts: [
        {
          ...sampleAlert,
          id: 99,
          severity: "LOW",
        },
      ],
    })
  );

  await h.render().loadAlerts();

  const current = h.render();

  assert.equal(current.hasLoadedAlerts, true);
  assert.equal(current.alerts.length, 1);
  assert.equal(current.alerts[0].id, 99);
  assert.equal(
    current.loadedQuery,
    current.currentQuery
  );
});

test("SEC-T12: pagination uses lookahead and correct offset", async () => {
  const h = createHarness({
    listAlerts: async () => ({
      alerts: makeRecords(11),
    }),
  });

  await h.render().loadAlerts();

  assert.equal(h.render().alerts.length, 10);
  assert.equal(h.render().hasNextPage, true);

  h.render().setPage(2);

  assert.equal(h.render().alerts.length, 0);
  assert.equal(h.render().hasNextPage, false);

  await h.render().loadAlerts();

  const requests = h.calls.filter(
    (call) => call.name === "listAlerts"
  );

  const options = requests.at(-1).args[0];

  assert.equal(options.limit, 11);
  assert.equal(options.offset, 20);
  assert.equal(h.render().hasNextPage, true);
});

test("SEC-T13: search and reset maintain query consistency", () => {
  const h = createHarness();

  h.render().setSourceIp(" 192.168.1.10 ");
  h.render().setPage(3);

  let prevented = false;

  h.render().handleSearch({
    preventDefault() {
      prevented = true;
    },
  });

  assert.equal(prevented, true);
  assert.equal(h.render().page, 0);
  assert.equal(
    h.render().appliedSourceIp,
    "192.168.1.10"
  );

  h.render().setSeverity("HIGH");
  h.render().setStatus("OPEN");

  h.render().handleResetFilters();

  const current = h.render();

  assert.equal(current.severity, "");
  assert.equal(current.status, "");
  assert.equal(current.sourceIp, "");
  assert.equal(current.appliedSourceIp, "");
  assert.equal(current.page, 0);
});

// ========================================
// CATEGORY 3
// ALERT DETAILS ERROR HANDLING
// 6 TESTS
// ========================================

test("SEC-T14: alert details load successfully", async () => {
  const h = createHarness();

  await h.render().handleViewAlert(7);

  const current = h.render();

  assert.equal(current.selectedAlert.id, 7);
  assert.equal(current.detailsLoading, false);
  assert.equal(current.error, "");
});

test("SEC-T15: details failure is sanitized", async () => {
  const h = createHarness({
    alertById: async () => {
      throw failure();
    },
  });

  await h.render().handleViewAlert(7);

  const current = h.render();

  assert.equal(current.selectedAlert, null);
  assert.match(current.error, /^Alert details:/);
  assert.equal(current.detailsLoading, false);

  assertSafe(current.error);
});

test("SEC-T16: failed details request clears old selection", async () => {
  const h = createHarness();

  await h.render().handleViewAlert(7);

  h.setImplementation("alertById", async () => {
    throw failure();
  });

  await h.render().handleViewAlert(8);

  assert.equal(h.render().selectedAlert, null);
});

test("SEC-T17: details cancellation remains silent", async () => {
  const h = createHarness({
    alertById: async () => {
      throw abortError();
    },
  });

  await h.render().handleViewAlert(7);

  const current = h.render();

  assert.equal(current.error, "");
  assert.equal(current.selectedAlert, null);
  assert.equal(current.detailsLoading, false);
});

test("SEC-T18: newer details request supersedes older request", async () => {
  const first = deferred();
  const second = deferred();

  const h = createHarness({
    alertById: (id) =>
      id === 7 ? first.promise : second.promise,
  });

  const oldRequest =
    h.render().handleViewAlert(7);

  const oldController =
    h.render().detailControllerRef.current;

  const newRequest =
    h.render().handleViewAlert(8);

  assert.equal(
    oldController.signal.aborted,
    true
  );

  second.resolve({
    ...sampleAlert,
    id: 8,
  });

  await newRequest;

  first.resolve({
    ...sampleAlert,
    id: 7,
  });

  await oldRequest;

  assert.equal(h.render().selectedAlert.id, 8);
});

test("SEC-T19: details request blocked during mutation", async () => {
  const h = createHarness();

  h.render().mutationLockRef.current = true;

  await h.render().handleViewAlert(7);

  assert.equal(h.count("alertById"), 0);
});

// ========================================
// CATEGORY 4
// MUTATION ERROR HANDLING
// 8 TESTS
// ========================================

test("SEC-T20: acknowledge succeeds and refreshes resources", async () => {
  const h = prepareMutation({
    alertById: async () => ({
      ...sampleAlert,
      status: "ACKNOWLEDGED",
    }),
  });

  await h.render().handleAlertAction("acknowledge");

  const current = h.render();

  assert.equal(h.count("acknowledgeAlert"), 1);
  assert.equal(h.count("resolveAlert"), 0);
  assert.equal(
    current.selectedAlert.status,
    "ACKNOWLEDGED"
  );

  assert.match(current.success, /successfully/);
  assert.equal(current.mutationWarning, null);

  assertMutationUnlocked(h);
});

test("SEC-T21: resolve succeeds", async () => {
  const h = prepareMutation({
    alertById: async () => ({
      ...sampleAlert,
      status: "RESOLVED",
    }),
  });

  await h.render().handleAlertAction("resolve");

  assert.equal(h.count("resolveAlert"), 1);
  assert.equal(
    h.render().selectedAlert.status,
    "RESOLVED"
  );

  assert.match(h.render().success, /successfully/);

  assertMutationUnlocked(h);
});

test("SEC-T22: unsupported action is rejected locally", async () => {
  const h = prepareMutation();

  await h.render().handleAlertAction("delete");

  assert.equal(h.count("acknowledgeAlert"), 0);
  assert.equal(h.count("resolveAlert"), 0);
  assert.equal(
    h.render().error,
    "Unsupported alert action."
  );

  assertMutationUnlocked(h);
});

test("SEC-T23: uncertain acknowledge outcome produces warning", async () => {
  const h = prepareMutation({
    acknowledgeAlert: async () => {
      throw failure();
    },
  });

  await h.render().handleAlertAction("acknowledge");

  const current = h.render();

  assert.equal(current.selectedAlert, null);
  assert.equal(current.success, "");
  assert.equal(
    current.mutationWarning.outcomeUnknown,
    true
  );

  assert.equal(current.mutationWarning.alertId, 7);
  assert.equal(h.count("acknowledgeAlert"), 1);
  assert.equal(h.count("listAlerts"), 0);

  assertSafe(current.mutationWarning);
  assertMutationUnlocked(h);
});

test("SEC-T24: uncertain resolve outcome is not retried", async () => {
  const h = prepareMutation({
    resolveAlert: async () => {
      throw failure();
    },
  });

  await h.render().handleAlertAction("resolve");

  assert.equal(h.count("resolveAlert"), 1);
  assert.equal(
    h.render().mutationWarning.outcomeUnknown,
    true
  );

  assert.equal(h.render().success, "");

  assertMutationUnlocked(h);
});

test("SEC-T25: cancelled mutation is treated as uncertain", async () => {
  const h = prepareMutation({
    acknowledgeAlert: async () => {
      throw abortError();
    },
  });

  await h.render().handleAlertAction("acknowledge");

  assert.equal(
    h.render().mutationWarning.outcomeUnknown,
    true
  );

  assert.equal(h.render().selectedAlert, null);

  assertMutationUnlocked(h);
});

test("SEC-T26: duplicate concurrent mutation is blocked", async () => {
  const pending = deferred();

  const h = prepareMutation({
    acknowledgeAlert: () => pending.promise,
  });

  const first =
    h.render().handleAlertAction("acknowledge");

  await h.render().handleAlertAction("resolve");

  assert.equal(h.count("acknowledgeAlert"), 1);
  assert.equal(h.count("resolveAlert"), 0);

  pending.resolve({
    alert_id: 7,
    status: "ACKNOWLEDGED",
  });

  await first;

  assertMutationUnlocked(h);
});

test("SEC-T27: mutation without selected alert is blocked", async () => {
  const h = createHarness();

  await h.render().handleAlertAction("resolve");

  assert.equal(h.count("resolveAlert"), 0);
  assert.equal(h.render().success, "");

  assertMutationUnlocked(h);
});

// ========================================
// CATEGORY 5
// POST-MUTATION REFRESH WARNINGS
// 6 TESTS
// ========================================

test("SEC-T28: complete refresh preserves success without warning", async () => {
  const h = prepareMutation();

  await h.render().handleAlertAction("acknowledge");

  const current = h.render();

  assert.match(current.success, /successfully/);
  assert.equal(current.mutationWarning, null);

  assert.equal(h.count("alertById"), 1);
  assert.equal(h.count("listAlerts"), 1);
  assert.equal(h.count("alertStats"), 1);
  assert.equal(h.count("onAlertUpdated"), 1);
});

test("SEC-T29: details refresh failure preserves confirmed mutation", async () => {
  const h = prepareMutation({
    alertById: async () => {
      throw failure();
    },
  });

  await h.render().handleAlertAction("acknowledge");

  const current = h.render();

  assert.match(current.success, /successfully/);

  assert.equal(
    current.selectedAlert.status,
    "ACKNOWLEDGED"
  );

  assert.equal(
    current.mutationWarning.severity,
    "warning"
  );

  assert.ok(
    current.mutationWarning.affectedResources
      .includes("Alert details")
  );

  assertSafe(current.mutationWarning);
});

test("SEC-T30: list refresh failure is reported separately", async () => {
  const h = prepareMutation({
    listAlerts: async () => {
      throw failure();
    },
  });

  await h.render().handleAlertAction("acknowledge");

  const current = h.render();

  assert.match(current.success, /successfully/);
  assert.ok(current.resourceFailures.alerts);

  assert.ok(
    current.mutationWarning.affectedResources
      .includes("Alert list or statistics")
  );

  assertSafe(current.mutationWarning);
});

test("SEC-T31: statistics refresh failure preserves mutation success", async () => {
  const h = prepareMutation({
    alertStats: async () => {
      throw failure();
    },
  });

  await h.render().handleAlertAction("resolve");

  const current = h.render();

  assert.match(current.success, /successfully/);
  assert.ok(current.resourceFailures.stats);

  assert.ok(
    current.mutationWarning.affectedResources
      .includes("Alert list or statistics")
  );
});

test("SEC-T32: Overview refresh failure produces warning", async () => {
  const h = prepareMutation({
    onAlertUpdated: async () => {
      throw failure();
    },
  });

  await h.render().handleAlertAction("resolve");

  const current = h.render();

  assert.match(current.success, /successfully/);

  assert.ok(
    current.mutationWarning.affectedResources
      .includes("Overview dashboard")
  );

  assertSafe(current.mutationWarning);
});

test("SEC-T33: multiple refresh failures preserve success and deduplicate resources", async () => {
  const h = prepareMutation({
    alertById: async () => {
      throw failure();
    },

    listAlerts: async () => {
      throw failure();
    },

    alertStats: async () => {
      throw failure();
    },

    onAlertUpdated: async () => {
      throw failure();
    },
  });

  await h.render().handleAlertAction("resolve");

  const current = h.render();

  assert.match(current.success, /successfully/);

  assert.deepEqual(
    current.mutationWarning.affectedResources,
    [
      "Alert details",
      "Alert list or statistics",
      "Overview dashboard",
    ]
  );

  assert.equal(h.count("resolveAlert"), 1);

  assertSafe(current.mutationWarning);
  assertMutationUnlocked(h);
});

// ========================================
// CATEGORY 6
// CANCELLATION AND LIFECYCLE PROTECTION
// 5 TESTS
// ========================================

test("SEC-T34: superseded list request cannot overwrite new records", async () => {
  const old = deferred();
  const fresh = deferred();

  let requestCount = 0;

  const h = createHarness({
    listAlerts: () => {
      requestCount++;

      return requestCount === 1
        ? old.promise
        : fresh.promise;
    },
  });

  const oldRequest = h.render().loadAlerts();

  const oldController =
    h.render().listControllerRef.current;

  const newRequest = h.render().loadAlerts();

  assert.equal(
    oldController.signal.aborted,
    true
  );

  fresh.resolve({
    alerts: [{ ...sampleAlert, id: 99 }],
  });

  await newRequest;

  old.resolve({
    alerts: [{ ...sampleAlert, id: 1 }],
  });

  const result = await oldRequest;

  assert.equal(result.cancelled, true);
  assert.equal(h.render().alerts[0].id, 99);
});

test("SEC-T35: cancelled list resource does not create error banner", async () => {
  const h = createHarness({
    listAlerts: async () => {
      throw abortError();
    },
  });

  const result = await h.render().loadAlerts();

  assert.equal(result.cancelled, true);
  assert.equal(result.failed.length, 0);
  assert.equal(
    h.render().resourceFailures.alerts,
    undefined
  );

  assert.equal(h.render().stats.total, 12);
});

test("SEC-T36: unmount cancels active list request", async () => {
  const pending = deferred();

  const h = createHarness({
    listAlerts: () => pending.promise,
  });

  const request = h.render().loadAlerts();

  const controller =
    h.render().listControllerRef.current;

  h.unmount();

  assert.equal(controller.signal.aborted, true);

  pending.resolve({
    alerts: makeRecords(5),
  });

  const result = await request;

  assert.equal(result.cancelled, true);
  assert.equal(h.render().alerts.length, 0);
  assert.equal(
    h.render().listControllerRef.current,
    null
  );
});

test("SEC-T37: unmount prevents late details update", async () => {
  const pending = deferred();

  const h = createHarness({
    alertById: () => pending.promise,
  });

  const request = h.render().handleViewAlert(7);

  const controller =
    h.render().detailControllerRef.current;

  h.unmount();

  assert.equal(controller.signal.aborted, true);

  pending.resolve({
    ...sampleAlert,
  });

  await request;

  assert.equal(h.render().selectedAlert, null);
});

test("SEC-T38: cancelled post-mutation details refresh produces warning", async () => {
  const h = prepareMutation({
    alertById: async () => {
      throw abortError();
    },
  });

  await h.render().handleAlertAction("resolve");

  const current = h.render();

  assert.match(current.success, /successfully/);

  assert.ok(
    current.mutationWarning.affectedResources
      .includes("Alert details")
  );

  assert.equal(
    current.mutationWarning.severity,
    "warning"
  );

  assert.equal(h.count("resolveAlert"), 1);

  assertMutationUnlocked(h);
});
