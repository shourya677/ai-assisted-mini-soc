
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

const source = readFileSync(
  new URL(
    "../src/components/MLDetection.jsx",
    import.meta.url
  ),
  "utf8"
);

const expectedHash =
  "BF341B552AFE2EDC4C6679CE563FD580638E6BA0731AD2A174A980E1857B21AE";

assert.equal(
  createHash("sha256").update(source).digest("hex").toUpperCase(),
  expectedHash,
  "ML component changed. Review the test harness."
);

const start = source.indexOf(
  "  const [stats, setStats]"
);

const end = source.indexOf(
  "  // USER INTERFACE",
  start
);

assert.ok(start >= 0);
assert.ok(end > start);

const componentBody = source.slice(start, end);

const SAMPLE_FILE = {
  name: "authentication_test.csv",
  size: 1024,
};

const SAMPLE_STATS = {
  total: 7,
  unassessed: 7,
};

const SAMPLE_ALERT = {
  id: 7,
  source_user: "test-user",
  source_computer: "test-computer",
};

const SAMPLE_RESULT = {
  filename: SAMPLE_FILE.name,
  status: "success",
  model: "Isolation Forest",
  records_processed: 100,
  windows_analyzed: 10,
  anomalies_detected: 2,
  alerts_saved: 2,
  features_used: ["failed_logins"],
};

function deferred() {
  let resolve;
  let reject;

  const promise = new Promise((res, rej) => {
    resolve = res;
    reject = rej;
  });

  return { promise, resolve, reject };
}

function event() {
  return {
    preventDefault() {},
  };
}

function createHarness(overrides = {}) {
  const states = [];
  const refs = [];

  let stateIndex = 0;
  let refIndex = 0;

  const calls = {
    stats: 0,
    alerts: 0,
    details: 0,
    analysis: 0,
    dashboard: 0,
    queries: [],
  };

  const api = {
    async mlAlertStats() {
      calls.stats++;
      return SAMPLE_STATS;
    },

    async listMlAlerts(options) {
      calls.alerts++;
      calls.queries.push(options);

      return {
        alerts: [SAMPLE_ALERT],
      };
    },

    async mlAlertById(id) {
      calls.details++;

      return {
        ...SAMPLE_ALERT,
        id,
      };
    },

    async analyzeMlFile() {
      calls.analysis++;
      return SAMPLE_RESULT;
    },

    ...overrides.api,
  };

  const onAnalysisComplete = async () => {
    calls.dashboard++;

    if (overrides.dashboard) {
      return overrides.dashboard();
    }

    return {
      successful: ["mlStats"],
      failed: [],
      cancelled: [],
    };
  };

  function useState(initial) {
    const index = stateIndex++;

    if (!(index in states)) {
      states[index] = initial;
    }

    return [
      states[index],

      (next) => {
        states[index] =
          typeof next === "function"
            ? next(states[index])
            : next;
      },
    ];
  }

  function useRef(initial) {
    const index = refIndex++;

    if (!(index in refs)) {
      refs[index] = { current: initial };
    }

    return refs[index];
  }

  function useCallback(callback) {
    return callback;
  }

  // Effects are not automatically executed.
  // Tests explicitly invoke the relevant handlers.
  function useEffect() {}

  const factory = new Function(
    "useState",
    "useRef",
    "useCallback",
    "useEffect",
    "api",
    "isAbortError",
    "presentError",
    "presentMutationFailure",
    "presentRefreshFailure",
    "formatErrorMessage",
    "onAnalysisComplete",
    "PAGE_SIZE",

    componentBody + `
      return {
        stats,
        alerts,
        hasLoadedAlerts,
        hasNextPage,
        resourceFailures,
        selectedFile,
        selectedAlert,
        analysisResult,
        analysisError,
        analysisWarning,
        analysisRecoveryRequired,
        analysisRecovering,
        analysisOutcomeUnknown,
        analyzing,
        loading,
        detailsLoading,
        error,
        page,
        filters,

        mountedRef,
        analysisLock,
        recoveryLock,

        setSelectedFile,
        setFilters,
        setPage,

        loadMlData,
        handleAnalysis,
        handleMlRecovery,
        handleFileSelection,
        clearSelectedFile,
        handleViewAlert,
        closeAlertDetails,
        changePage,
      };
    `
  );

  function render() {
    stateIndex = 0;
    refIndex = 0;

    return factory(
      useState,
      useRef,
      useCallback,
      useEffect,
      api,
      (error) => error?.name === "AbortError",
      presentError,
      presentMutationFailure,
      presentRefreshFailure,
      formatErrorMessage,
      onAnalysisComplete,
      10
    );
  }

  const initial = render();

  initial.mountedRef.current = true;
  initial.setSelectedFile(SAMPLE_FILE);

  return {
    render,
    calls,
    api,
  };
}

const privateError = () =>
  new Error("PRIVATE_BACKEND_DIAGNOSTIC");

// ============================================================
// RESOURCE AVAILABILITY
// ============================================================

test("ML-E01: Successful statistics and list load", async () => {
  const h = createHarness();

  const result = await h.render().loadMlData();

  const state = h.render();

  assert.deepEqual(state.stats, SAMPLE_STATS);
  assert.deepEqual(state.alerts, [SAMPLE_ALERT]);
  assert.equal(state.hasLoadedAlerts, true);
  assert.deepEqual(result.failed, []);
  assert.deepEqual(state.resourceFailures, {});
});

test("ML-E02: Statistics failure preserves successful list", async () => {
  const h = createHarness({
    api: {
      mlAlertStats: async () => {
        throw privateError();
      },
    },
  });

  await h.render().loadMlData();

  const state = h.render();

  assert.equal(state.stats, null);
  assert.equal(state.hasLoadedAlerts, true);
  assert.equal(state.alerts.length, 1);
  assert.ok(state.resourceFailures.stats);
});

test("ML-E03: List failure preserves successful statistics", async () => {
  const h = createHarness({
    api: {
      listMlAlerts: async () => {
        throw privateError();
      },
    },
  });

  await h.render().loadMlData();

  const state = h.render();

  assert.deepEqual(state.stats, SAMPLE_STATS);
  assert.equal(state.hasLoadedAlerts, false);
  assert.ok(state.resourceFailures.alerts);
});

test("ML-E04: Complete read failure is sanitized", async () => {
  const h = createHarness({
    api: {
      mlAlertStats: async () => {
        throw privateError();
      },

      listMlAlerts: async () => {
        throw privateError();
      },
    },
  });

  const result = await h.render().loadMlData();

  assert.equal(result.failed.length, 2);

  assert.doesNotMatch(
    JSON.stringify(h.render().resourceFailures),
    /PRIVATE_BACKEND_DIAGNOSTIC/
  );
});

test("ML-E05: Same-query failure retains previously loaded alerts", async () => {
  const h = createHarness();

  await h.render().loadMlData();

  h.api.listMlAlerts = async () => {
    throw privateError();
  };

  await h.render().loadMlData();

  const state = h.render();

  assert.equal(state.hasLoadedAlerts, true);
  assert.equal(state.alerts.length, 1);
  assert.ok(state.resourceFailures.alerts);
});

test("ML-E06: New-query failure hides previous query records", async () => {
  const h = createHarness();

  await h.render().loadMlData();

  h.render().setFilters({
    sourceUser: "different-user",
    sourceComputer: "",
  });

  h.api.listMlAlerts = async () => {
    throw privateError();
  };

  await h.render().loadMlData();

  const state = h.render();

  assert.equal(state.hasLoadedAlerts, false);
  assert.deepEqual(state.alerts, []);
  assert.equal(state.hasNextPage, false);
});

test("ML-E07: Successful recovery clears resource failure", async () => {
  const h = createHarness();

  h.api.listMlAlerts = async () => {
    throw privateError();
  };

  await h.render().loadMlData();

  assert.ok(h.render().resourceFailures.alerts);

  h.api.listMlAlerts = async () => ({
    alerts: [SAMPLE_ALERT],
  });

  await h.render().loadMlData();

  assert.deepEqual(h.render().resourceFailures, {});
  assert.equal(h.render().hasLoadedAlerts, true);
});

test("ML-E08: Genuine empty response remains available", async () => {
  const h = createHarness({
    api: {
      listMlAlerts: async () => ({
        alerts: [],
      }),
    },
  });

  await h.render().loadMlData();

  const state = h.render();

  assert.equal(state.hasLoadedAlerts, true);
  assert.deepEqual(state.alerts, []);
  assert.deepEqual(state.resourceFailures, {});
});

test("ML-E09: Malformed statistics are rejected", async () => {
  const h = createHarness({
    api: {
      mlAlertStats: async () => ({
        total: -1,
        unassessed: "7",
      }),
    },
  });

  await h.render().loadMlData();

  assert.equal(h.render().stats, null);
  assert.ok(h.render().resourceFailures.stats);
});

test("ML-E10: Malformed alert list is rejected", async () => {
  const h = createHarness({
    api: {
      listMlAlerts: async () => ({
        alerts: null,
      }),
    },
  });

  await h.render().loadMlData();

  assert.equal(h.render().hasLoadedAlerts, false);
  assert.ok(h.render().resourceFailures.alerts);
});

// ============================================================
// ALERT DETAILS
// ============================================================

test("ML-E11: Alert details load successfully", async () => {
  const h = createHarness();

  await h.render().handleViewAlert(7);

  assert.equal(h.render().selectedAlert.id, 7);
  assert.equal(h.render().detailsLoading, false);
});

test("ML-E12: Alert details failure is sanitized", async () => {
  const h = createHarness({
    api: {
      mlAlertById: async () => {
        throw privateError();
      },
    },
  });

  await h.render().handleViewAlert(7);

  const state = h.render();

  assert.equal(state.selectedAlert, null);
  assert.ok(state.error);

  assert.doesNotMatch(
    state.error,
    /PRIVATE_BACKEND_DIAGNOSTIC/
  );
});

test("ML-E13: Closing details invalidates pending response", async () => {
  const pending = deferred();

  const h = createHarness({
    api: {
      mlAlertById: () => pending.promise,
    },
  });

  const request = h.render().handleViewAlert(7);

  h.render().closeAlertDetails();

  pending.resolve(SAMPLE_ALERT);

  await request;

  assert.equal(h.render().selectedAlert, null);
  assert.equal(h.render().detailsLoading, false);
});

// ============================================================
// CSV VALIDATION
// ============================================================

test("ML-E14: Unsupported file is rejected", () => {
  const h = createHarness();

  h.render().handleFileSelection({
    target: {
      files: [{ name: "invalid.txt", size: 100 }],
      value: "invalid.txt",
    },
  });

  assert.equal(h.render().selectedFile, null);

  assert.match(
    h.render().analysisError,
    /Only CSV files are allowed/
  );
});

test("ML-E15: Empty CSV is rejected", () => {
  const h = createHarness();

  h.render().handleFileSelection({
    target: {
      files: [{ name: "empty.csv", size: 0 }],
      value: "empty.csv",
    },
  });

  assert.equal(h.render().selectedFile, null);
  assert.match(h.render().analysisError, /empty/i);
});

test("ML-E16: Missing file prevents analysis", async () => {
  const h = createHarness();

  h.render().setSelectedFile(null);

  await h.render().handleAnalysis(event());

  assert.equal(h.calls.analysis, 0);
});

// ============================================================
// SUCCESSFUL ANALYSIS
// ============================================================

test("ML-E17: Successful analysis uploads exactly once", async () => {
  const h = createHarness();

  await h.render().handleAnalysis(event());

  assert.equal(h.calls.analysis, 1);
  assert.equal(h.render().analyzing, false);
});

test("ML-E18: Successful analysis preserves response", async () => {
  const h = createHarness();

  await h.render().handleAnalysis(event());

  assert.deepEqual(
    h.render().analysisResult,
    SAMPLE_RESULT
  );

  assert.equal(h.render().analysisError, "");
  assert.equal(h.render().analysisWarning, "");
});

test("ML-E19: Analysis refreshes ML resources and dashboard", async () => {
  const h = createHarness();

  await h.render().handleAnalysis(event());

  assert.equal(h.calls.stats, 1);
  assert.equal(h.calls.alerts, 1);
  assert.equal(h.calls.dashboard, 1);
});

test("ML-E20: Successful analysis resets filters and pagination", async () => {
  const h = createHarness();

  h.render().setFilters({
    sourceUser: "old-user",
    sourceComputer: "old-computer",
  });

  h.render().setPage(3);

  await h.render().handleAnalysis(event());

  assert.equal(h.render().page, 0);

  assert.deepEqual(h.render().filters, {
    sourceUser: "",
    sourceComputer: "",
  });

  assert.equal(h.calls.queries[0].offset, 0);
});

// ============================================================
// UNCERTAIN ANALYSIS OUTCOMES
// ============================================================

test("ML-E21: Unknown upload failure requires recovery", async () => {
  const h = createHarness({
    api: {
      analyzeMlFile: async () => {
        throw privateError();
      },
    },
  });

  await h.render().handleAnalysis(event());

  const state = h.render();

  assert.equal(state.analysisOutcomeUnknown, true);
  assert.equal(state.analysisRecoveryRequired, true);
  assert.equal(state.analysisResult, null);
  assert.equal(state.analysisError, "");
  assert.ok(state.analysisWarning);

  assert.doesNotMatch(
    state.analysisWarning,
    /PRIVATE_BACKEND_DIAGNOSTIC/
  );
});

test("ML-E22: Malformed success response is treated as uncertain", async () => {
  const h = createHarness({
    api: {
      analyzeMlFile: async () => ({
        status: "success",
      }),
    },
  });

  await h.render().handleAnalysis(event());

  assert.equal(h.render().analysisResult, null);
  assert.equal(h.render().analysisOutcomeUnknown, true);
  assert.equal(h.render().analysisRecoveryRequired, true);
});

test("ML-E23: Uncertain outcome blocks immediate resubmission", async () => {
  let attempts = 0;

  const h = createHarness({
    api: {
      analyzeMlFile: async () => {
        attempts++;
        throw privateError();
      },
    },
  });

  await h.render().handleAnalysis(event());
  await h.render().handleAnalysis(event());

  assert.equal(attempts, 1);
});

test("ML-E24: Recovery requirement prevents file replacement", async () => {
  const h = createHarness({
    api: {
      analyzeMlFile: async () => {
        throw privateError();
      },
    },
  });

  await h.render().handleAnalysis(event());

  h.render().handleFileSelection({
    target: {
      files: [{ name: "another.csv", size: 500 }],
      value: "another.csv",
    },
  });

  assert.deepEqual(
    h.render().selectedFile,
    SAMPLE_FILE
  );
});

test("ML-E25: Recovery requirement prevents clearing selected file", async () => {
  const h = createHarness({
    api: {
      analyzeMlFile: async () => {
        throw privateError();
      },
    },
  });

  await h.render().handleAnalysis(event());

  h.render().clearSelectedFile();

  assert.deepEqual(
    h.render().selectedFile,
    SAMPLE_FILE
  );
});

// ============================================================
// POST-ANALYSIS REFRESH FAILURES
// ============================================================

test("ML-E26: Statistics failure preserves successful analysis", async () => {
  const h = createHarness({
    api: {
      mlAlertStats: async () => {
        throw privateError();
      },
    },
  });

  await h.render().handleAnalysis(event());

  const state = h.render();

  assert.deepEqual(state.analysisResult, SAMPLE_RESULT);
  assert.equal(state.analysisRecoveryRequired, true);
  assert.equal(state.analysisOutcomeUnknown, false);
  assert.equal(state.analysisError, "");
  assert.ok(state.analysisWarning);
});

test("ML-E27: Alert-list failure preserves successful analysis", async () => {
  const h = createHarness({
    api: {
      listMlAlerts: async () => {
        throw privateError();
      },
    },
  });

  await h.render().handleAnalysis(event());

  assert.deepEqual(h.render().analysisResult, SAMPLE_RESULT);
  assert.equal(h.render().analysisRecoveryRequired, true);
});

test("ML-E28: Parent refresh failure requires recovery", async () => {
  const h = createHarness({
    dashboard: async () => {
      throw privateError();
    },
  });

  await h.render().handleAnalysis(event());

  assert.deepEqual(h.render().analysisResult, SAMPLE_RESULT);
  assert.equal(h.render().analysisRecoveryRequired, true);

  assert.doesNotMatch(
    h.render().analysisWarning,
    /PRIVATE_BACKEND_DIAGNOSTIC/
  );
});

test("ML-E29: Cancelled parent refresh produces warning", async () => {
  const h = createHarness({
    dashboard: async () => ({
      successful: [],
      failed: [],
      cancelled: ["mlStats"],
    }),
  });

  await h.render().handleAnalysis(event());

  assert.equal(h.render().analysisRecoveryRequired, true);
  assert.ok(h.render().analysisWarning);
  assert.deepEqual(h.render().analysisResult, SAMPLE_RESULT);
});

// ============================================================
// RECOVERY
// ============================================================

test("ML-E30: Recovery refreshes records without reuploading", async () => {
  const h = createHarness();

  h.api.mlAlertStats = async () => {
    throw privateError();
  };

  await h.render().handleAnalysis(event());

  h.api.mlAlertStats = async () => SAMPLE_STATS;

  await h.render().handleMlRecovery();

  assert.equal(h.calls.analysis, 1);
  assert.equal(h.calls.alerts, 2);
  assert.equal(h.calls.dashboard, 2);
  assert.equal(h.render().analysisRecoveryRequired, false);
});

test("ML-E31: Confirmed-analysis recovery clears warning", async () => {
  const h = createHarness();

  h.api.listMlAlerts = async () => {
    throw privateError();
  };

  await h.render().handleAnalysis(event());

  h.api.listMlAlerts = async () => ({
    alerts: [SAMPLE_ALERT],
  });

  await h.render().handleMlRecovery();

  const state = h.render();

  assert.equal(state.analysisWarning, "");
  assert.equal(state.analysisRecoveryRequired, false);
  assert.deepEqual(state.analysisResult, SAMPLE_RESULT);
});

test("ML-E32: Uncertain outcome remains uncertain after recovery", async () => {
  const h = createHarness({
    api: {
      analyzeMlFile: async () => {
        throw privateError();
      },
    },
  });

  await h.render().handleAnalysis(event());
  await h.render().handleMlRecovery();

  const state = h.render();

  assert.equal(state.analysisRecoveryRequired, false);
  assert.equal(state.analysisOutcomeUnknown, true);
  assert.equal(state.analysisResult, null);

  assert.match(
    state.analysisWarning,
    /remains uncertain/i
  );
});

test("ML-E33: Failed recovery retains submission protection", async () => {
  const h = createHarness({
    api: {
      analyzeMlFile: async () => {
        throw privateError();
      },

      mlAlertStats: async () => {
        throw privateError();
      },
    },
  });

  await h.render().handleAnalysis(event());
  await h.render().handleMlRecovery();

  assert.equal(h.render().analysisRecoveryRequired, true);
  assert.equal(h.render().analysisRecovering, false);
  assert.equal(h.render().recoveryLock.current, false);
});

test("ML-E34: Cancelled recovery retains submission protection", async () => {
  const h = createHarness({
    api: {
      analyzeMlFile: async () => {
        throw privateError();
      },
    },

    dashboard: async () => ({
      successful: [],
      failed: [],
      cancelled: ["mlStats"],
    }),
  });

  await h.render().handleAnalysis(event());
  await h.render().handleMlRecovery();

  assert.equal(h.render().analysisRecoveryRequired, true);
});

// ============================================================
// CONCURRENCY AND LIFECYCLE
// ============================================================

test("ML-E35: Concurrent analysis submits only one upload", async () => {
  const pending = deferred();

  let attempts = 0;

  const h = createHarness({
    api: {
      analyzeMlFile: () => {
        attempts++;
        return pending.promise;
      },
    },
  });

  const first = h.render().handleAnalysis(event());
  const second = h.render().handleAnalysis(event());

  pending.resolve(SAMPLE_RESULT);

  await Promise.all([first, second]);

  assert.equal(attempts, 1);
  assert.equal(h.render().analysisLock.current, false);
});

test("ML-E36: Concurrent recovery runs only once", async () => {
  const pending = deferred();

  const h = createHarness({
    api: {
      analyzeMlFile: async () => {
        throw privateError();
      },

      mlAlertStats: () => pending.promise,
    },
  });

  await h.render().handleAnalysis(event());

  const first = h.render().handleMlRecovery();
  const second = h.render().handleMlRecovery();

  pending.resolve(SAMPLE_STATS);

  await Promise.all([first, second]);

  assert.equal(h.calls.alerts, 1);
  assert.equal(h.calls.dashboard, 1);
  assert.equal(h.render().recoveryLock.current, false);
});

test("ML-E37: Superseded list response cannot overwrite current records", async () => {
  const pending = deferred();

  const h = createHarness();

  h.api.listMlAlerts = () => pending.promise;

  const first = h.render().loadMlData();

  h.api.listMlAlerts = async () => ({
    alerts: [{ ...SAMPLE_ALERT, id: 99 }],
  });

  await h.render().loadMlData();

  pending.resolve({
    alerts: [{ ...SAMPLE_ALERT, id: 1 }],
  });

  await first;

  assert.equal(h.render().alerts[0].id, 99);
});

test("ML-E38: Unmounted component prevents analysis submission", async () => {
  const h = createHarness();

  h.render().mountedRef.current = false;

  await h.render().handleAnalysis(event());

  assert.equal(h.calls.analysis, 0);
});

test("ML-E39: Unmount during analysis prevents child result updates", async () => {
  const pending = deferred();

  const h = createHarness({
    api: {
      analyzeMlFile: () => pending.promise,
    },
  });

  const request = h.render().handleAnalysis(event());

  h.render().mountedRef.current = false;

  pending.resolve(SAMPLE_RESULT);

  await request;

  assert.equal(h.render().analysisResult, null);
  assert.equal(h.calls.dashboard, 1);
  assert.equal(h.render().analysisLock.current, false);
});

test("ML-E40: Unmount during recovery prevents warning clearance", async () => {
  const pending = deferred();

  const h = createHarness({
    api: {
      analyzeMlFile: async () => {
        throw privateError();
      },

      mlAlertStats: () => pending.promise,
    },
  });

  await h.render().handleAnalysis(event());

  const request = h.render().handleMlRecovery();

  h.render().mountedRef.current = false;

  pending.resolve(SAMPLE_STATS);

  await request;

  assert.equal(h.render().analysisRecoveryRequired, true);
  assert.equal(h.render().recoveryLock.current, false);
});
