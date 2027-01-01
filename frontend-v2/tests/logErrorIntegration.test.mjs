
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createHash } from "node:crypto";

import {
  presentMutationFailure,
  presentRefreshFailure,
  formatErrorMessage,
} from "../src/errorPresentation.js";

import {
  REFRESH_GROUPS,
} from "../src/dashboardResources.js";

// ==========================================================
// PRODUCTION SOURCE VERIFICATION
// ==========================================================

const sourceBuffer = readFileSync(
  new URL("../src/App.jsx", import.meta.url)
);

const sourceHash = createHash("sha256")
  .update(sourceBuffer)
  .digest("hex")
  .toUpperCase();

assert.equal(
  sourceHash,
  "2C83AD4A1F9544399848A91240203A3AF84EF187DC9DB59DDE5ADA6E25608C46",
  "App.jsx changed. Review the handler extraction before running these tests."
);

const source = sourceBuffer
  .toString("utf8")
  .replace(/\r\n/g, "\n");

// ==========================================================
// EXTRACT ACTUAL PRODUCTION HANDLERS
// ==========================================================

function extractHandler(name) {
  const marker = `  const ${name} = async`;

  const start = source.indexOf(marker);

  assert.notEqual(
    start,
    -1,
    `Unable to locate ${name}`
  );

  const remaining = source.slice(start);

  const boundary = /^  \};[ \t]*$/m.exec(remaining);

  assert.ok(
    boundary,
    `Unable to locate boundary for ${name}`
  );

  return remaining.slice(
    0,
    boundary.index + boundary[0].length
  );
}

const handlerSource = [
  extractHandler("handleLogAnalysis"),
  extractHandler("handleLogRecovery"),
].join("\n\n");

// ==========================================================
// TEST FIXTURES
// ==========================================================

const SAMPLE_FILE = Object.freeze({
  name: "sample_security.log",
  size: 128,
});

const SAMPLE_RESULT = Object.freeze({
  filename: "sample_security.log",
  alerts_found: 3,
  incidents_created: 1,
  alerts: [],
  incidents: [],
});

function successfulRefresh() {
  return {
    successful: [...REFRESH_GROUPS.LOG_ANALYSIS],
    failed: [],
    cancelled: [],
  };
}

function failedRefresh() {
  return {
    successful: ["alerts", "incidents"],
    failed: [
      {
        resource: "alertStats",
        message: "Internal database diagnostic",
      },
    ],
    cancelled: [],
  };
}

function cancelledRefresh() {
  return {
    successful: ["alertStats", "alerts"],
    failed: [],
    cancelled: ["incidents"],
  };
}

function deferred() {
  let resolve;
  let reject;

  const promise = new Promise((res, rej) => {
    resolve = res;
    reject = rej;
  });

  return {
    promise,
    resolve,
    reject,
  };
}

// ==========================================================
// PRODUCTION HANDLER HARNESS
// ==========================================================

function createHarness(options = {}) {
  const state = {
    selectedLogFile: SAMPLE_FILE,
    analysisResult: null,
    analysisError: "",
    analysisWarning: "",
    analyzing: false,
    analysisRecoveryRequired: false,
    analysisRecovering: false,
    analysisOutcomeUnknown: false,
    ...options.state,
  };

  const calls = {
    uploads: [],
    refreshes: [],
    prevented: 0,
    updates: [],
  };

  const dashboardMountedRef = {
    current: true,
  };

  const logAnalysisLockRef = {
    current: false,
  };

  const logRecoveryLockRef = {
    current: false,
  };

  function updateState(key, value) {
    state[key] =
      typeof value === "function"
        ? value(state[key])
        : value;

    calls.updates.push(key);
  }

  const api = {
    analyzeLogFile(file) {
      calls.uploads.push(file);

      if (options.analyze) {
        return options.analyze(file);
      }

      return Promise.resolve(SAMPLE_RESULT);
    },
  };

  async function refreshDashboard(resources) {
    calls.refreshes.push([...resources]);

    if (options.refresh) {
      return options.refresh(resources);
    }

    return successfulRefresh();
  }

  const context = {
    api,
    refreshDashboard,
    REFRESH_GROUPS,
    dashboardMountedRef,
    logAnalysisLockRef,
    logRecoveryLockRef,
    presentMutationFailure,
    presentRefreshFailure,
    formatErrorMessage,
  };

  const stateKeys = [
    "selectedLogFile",
    "analysisResult",
    "analysisError",
    "analysisWarning",
    "analyzing",
    "analysisRecoveryRequired",
    "analysisRecovering",
    "analysisOutcomeUnknown",
  ];

  for (const key of stateKeys) {
    Object.defineProperty(context, key, {
      enumerable: true,
      get: () => state[key],
    });

    const setter =
      "set" + key[0].toUpperCase() + key.slice(1);

    context[setter] = (value) =>
      updateState(key, value);
  }

  const names = Object.keys(context);

  // Simulate a fresh render when invoking a handler.
  function getHandlers() {
    const factory = new Function(
      ...names,
      `
        ${handlerSource}

        return {
          handleLogAnalysis,
          handleLogRecovery
        };
      `
    );

    return factory(
      ...names.map((name) => context[name])
    );
  }

  return {
    state,
    calls,
    dashboardMountedRef,
    logAnalysisLockRef,
    logRecoveryLockRef,

    analyze() {
      return getHandlers().handleLogAnalysis({
        preventDefault() {
          calls.prevented++;
        },
      });
    },

    recover() {
      return getHandlers().handleLogRecovery();
    },
  };
}

// ==========================================================
// GROUP A - VALIDATION AND SUBMISSION GUARDS
// ==========================================================

test("LOG-E01: Missing file prevents upload", async () => {
  const app = createHarness({
    state: {
      selectedLogFile: null,
    },
  });

  await app.analyze();

  assert.equal(app.calls.uploads.length, 0);
  assert.equal(app.calls.refreshes.length, 0);
  assert.match(app.state.analysisError, /select a log file/i);
});

test("LOG-E02: Unmounted application prevents submission", async () => {
  const app = createHarness();

  app.dashboardMountedRef.current = false;

  await app.analyze();

  assert.equal(app.calls.uploads.length, 0);
  assert.equal(app.calls.updates.length, 0);
});

test("LOG-E03: Active analysis lock prevents submission", async () => {
  const app = createHarness();

  app.logAnalysisLockRef.current = true;

  await app.analyze();

  assert.equal(app.calls.uploads.length, 0);
});

test("LOG-E04: Required recovery prevents submission", async () => {
  const app = createHarness({
    state: {
      analysisRecoveryRequired: true,
    },
  });

  await app.analyze();

  assert.equal(app.calls.uploads.length, 0);
});

test("LOG-E05: Active recovery prevents submission", async () => {
  const app = createHarness();

  app.logRecoveryLockRef.current = true;

  await app.analyze();

  assert.equal(app.calls.uploads.length, 0);
});

// ==========================================================
// GROUP B - SUCCESSFUL ANALYSIS
// ==========================================================

test("LOG-E06: Successful analysis uploads selected file once", async () => {
  const app = createHarness();

  await app.analyze();

  assert.equal(app.calls.uploads.length, 1);
  assert.equal(app.calls.uploads[0], SAMPLE_FILE);
  assert.equal(app.calls.prevented, 1);
});

test("LOG-E07: Successful analysis preserves backend response", async () => {
  const app = createHarness();

  await app.analyze();

  assert.deepEqual(
    app.state.analysisResult,
    SAMPLE_RESULT
  );

  assert.equal(app.state.analysisError, "");
  assert.equal(app.state.analysisWarning, "");
  assert.equal(app.state.analyzing, false);
  assert.equal(app.logAnalysisLockRef.current, false);
});

test("LOG-E08: Successful analysis refreshes only affected resources", async () => {
  const app = createHarness();

  await app.analyze();

  assert.deepEqual(
    app.calls.refreshes,
    [REFRESH_GROUPS.LOG_ANALYSIS]
  );

  assert.equal(
    app.state.analysisRecoveryRequired,
    false
  );
});

// ==========================================================
// GROUP C - FAILURE AND UNCERTAIN OUTCOME
// ==========================================================

test("LOG-E09: Synchronous unsupported-format validation remains an error", async () => {
  const app = createHarness({
    analyze() {
      throw new Error(
        "Unsupported file type. Upload a .log, .txt, .csv, or .json file."
      );
    },
  });

  await app.analyze();

  assert.match(
    app.state.analysisError,
    /unsupported|invalid|supported|valid/i
  );

  assert.equal(app.state.analysisWarning, "");
  assert.equal(app.state.analysisRecoveryRequired, false);
  assert.equal(app.calls.refreshes.length, 0);
});

test("LOG-E10: Synchronous empty-file validation remains an error", async () => {
  const app = createHarness({
    analyze() {
      throw new Error("The selected file is empty.");
    },
  });

  await app.analyze();

  assert.match(app.state.analysisError, /empty|valid/i);
  assert.equal(app.state.analysisOutcomeUnknown, false);
  assert.equal(app.state.analysisRecoveryRequired, false);
});

test("LOG-E11: Asynchronous unknown failure requires recovery", async () => {
  const app = createHarness({
    analyze() {
      return Promise.reject(
        new Error("PRIVATE_INTERNAL_DIAGNOSTIC")
      );
    },
  });

  await app.analyze();

  assert.equal(app.state.analysisResult, null);
  assert.equal(app.state.analysisError, "");
  assert.equal(app.state.analysisOutcomeUnknown, true);
  assert.equal(app.state.analysisRecoveryRequired, true);

  assert.match(
    app.state.analysisWarning,
    /may have completed/i
  );

  assert.doesNotMatch(
    app.state.analysisWarning,
    /PRIVATE_INTERNAL_DIAGNOSTIC/
  );

  assert.equal(app.calls.uploads.length, 1);
  assert.equal(app.calls.refreshes.length, 0);
});

test("LOG-E12: Uncertain analysis cannot be immediately resubmitted", async () => {
  const app = createHarness({
    analyze() {
      return Promise.reject(
        new Error("Connection interrupted")
      );
    },
  });

  await app.analyze();
  await app.analyze();

  assert.equal(app.calls.uploads.length, 1);
  assert.equal(app.state.analysisRecoveryRequired, true);
});

// ==========================================================
// GROUP D - POST-ANALYSIS REFRESH FAILURES
// ==========================================================

test("LOG-E13: Partial refresh failure preserves successful analysis", async () => {
  const app = createHarness({
    refresh: failedRefresh,
  });

  await app.analyze();

  assert.deepEqual(
    app.state.analysisResult,
    SAMPLE_RESULT
  );

  assert.equal(app.state.analysisError, "");
  assert.equal(app.state.analysisRecoveryRequired, true);
  assert.equal(app.state.analysisOutcomeUnknown, false);

  assert.match(app.state.analysisWarning, /succeeded/i);

  assert.doesNotMatch(
    app.state.analysisWarning,
    /Internal database diagnostic/
  );
});

test("LOG-E14: Cancelled refresh produces a warning", async () => {
  const app = createHarness({
    refresh: cancelledRefresh,
  });

  await app.analyze();

  assert.deepEqual(
    app.state.analysisResult,
    SAMPLE_RESULT
  );

  assert.match(app.state.analysisWarning, /refresh/i);
  assert.equal(app.state.analysisRecoveryRequired, true);
  assert.equal(app.state.analysisError, "");
});

test("LOG-E15: Unexpected refresh exception is sanitized", async () => {
  const app = createHarness({
    refresh() {
      throw new Error("PRIVATE_REFRESH_EXCEPTION");
    },
  });

  await app.analyze();

  assert.deepEqual(
    app.state.analysisResult,
    SAMPLE_RESULT
  );

  assert.equal(app.state.analysisRecoveryRequired, true);

  assert.doesNotMatch(
    app.state.analysisWarning,
    /PRIVATE_REFRESH_EXCEPTION/
  );
});

test("LOG-E16: Refresh failure does not repeat completed upload", async () => {
  const app = createHarness({
    refresh: failedRefresh,
  });

  await app.analyze();
  await app.analyze();

  assert.equal(app.calls.uploads.length, 1);
  assert.equal(app.calls.refreshes.length, 1);
});

// ==========================================================
// GROUP E - TARGETED RECOVERY
// ==========================================================

test("LOG-E17: Recovery refreshes affected resources without upload", async () => {
  const app = createHarness({
    state: {
      analysisRecoveryRequired: true,
      analysisWarning: "Refresh required",
    },
  });

  await app.recover();

  assert.equal(app.calls.uploads.length, 0);

  assert.deepEqual(
    app.calls.refreshes,
    [REFRESH_GROUPS.LOG_ANALYSIS]
  );
});

test("LOG-E18: Successful recovery clears confirmed-analysis warning", async () => {
  const app = createHarness({
    state: {
      analysisResult: SAMPLE_RESULT,
      analysisRecoveryRequired: true,
      analysisWarning: "Refresh required",
    },
  });

  await app.recover();

  assert.equal(app.state.analysisRecoveryRequired, false);
  assert.equal(app.state.analysisWarning, "");

  assert.deepEqual(
    app.state.analysisResult,
    SAMPLE_RESULT
  );
});

test("LOG-E19: Recovery preserves uncertainty after successful refresh", async () => {
  const app = createHarness({
    state: {
      analysisOutcomeUnknown: true,
      analysisRecoveryRequired: true,
      analysisWarning: "Uncertain analysis",
    },
  });

  await app.recover();

  assert.equal(app.state.analysisRecoveryRequired, false);
  assert.equal(app.state.analysisOutcomeUnknown, true);
  assert.equal(app.state.analysisResult, null);

  assert.match(
    app.state.analysisWarning,
    /remains uncertain/i
  );

  assert.equal(app.calls.uploads.length, 0);
});

test("LOG-E20: Failed recovery retains submission protection", async () => {
  const app = createHarness({
    state: {
      analysisRecoveryRequired: true,
    },
    refresh: failedRefresh,
  });

  await app.recover();

  assert.equal(app.state.analysisRecoveryRequired, true);
  assert.match(app.state.analysisWarning, /refresh/i);
  assert.equal(app.calls.uploads.length, 0);
});

test("LOG-E21: Cancelled recovery retains submission protection", async () => {
  const app = createHarness({
    state: {
      analysisRecoveryRequired: true,
      analysisOutcomeUnknown: true,
    },
    refresh: cancelledRefresh,
  });

  await app.recover();

  assert.equal(app.state.analysisRecoveryRequired, true);

  assert.match(
    app.state.analysisWarning,
    /uncertain/i
  );
});

test("LOG-E22: Recovery exception is sanitized and releases lock", async () => {
  const app = createHarness({
    state: {
      analysisRecoveryRequired: true,
      analysisOutcomeUnknown: true,
    },
    refresh() {
      throw new Error("PRIVATE_RECOVERY_EXCEPTION");
    },
  });

  await app.recover();

  assert.equal(app.state.analysisRecoveryRequired, true);
  assert.equal(app.state.analysisRecovering, false);
  assert.equal(app.logRecoveryLockRef.current, false);

  assert.doesNotMatch(
    app.state.analysisWarning,
    /PRIVATE_RECOVERY_EXCEPTION/
  );
});

// ==========================================================
// GROUP F - CONCURRENCY AND UNMOUNT PROTECTION
// ==========================================================

test("LOG-E23: Concurrent submissions produce only one upload", async () => {
  const pending = deferred();

  const app = createHarness({
    analyze: () => pending.promise,
  });

  const first = app.analyze();

  await app.analyze();

  assert.equal(app.calls.uploads.length, 1);

  pending.resolve(SAMPLE_RESULT);

  await first;

  assert.equal(app.logAnalysisLockRef.current, false);
  assert.equal(app.state.analyzing, false);
});

test("LOG-E24: Concurrent recovery requests produce one refresh operation", async () => {
  const pending = deferred();

  const app = createHarness({
    state: {
      analysisRecoveryRequired: true,
    },
    refresh: () => pending.promise,
  });

  const first = app.recover();

  await app.recover();

  assert.equal(app.calls.refreshes.length, 1);

  pending.resolve(successfulRefresh());

  await first;

  assert.equal(app.logRecoveryLockRef.current, false);
  assert.equal(app.state.analysisRecovering, false);
});

test("LOG-E25: Unmount during analysis prevents subsequent state updates", async () => {
  const pending = deferred();

  const app = createHarness({
    analyze: () => pending.promise,
  });

  const operation = app.analyze();

  app.dashboardMountedRef.current = false;

  const updatesBeforeCompletion =
    app.calls.updates.length;

  pending.resolve(SAMPLE_RESULT);

  await operation;

  assert.equal(
    app.calls.updates.length,
    updatesBeforeCompletion
  );

  assert.equal(app.calls.refreshes.length, 0);
  assert.equal(app.logAnalysisLockRef.current, false);
});

test("LOG-E26: Unmount during recovery prevents subsequent state updates", async () => {
  const pending = deferred();

  const app = createHarness({
    state: {
      analysisRecoveryRequired: true,
    },
    refresh: () => pending.promise,
  });

  const operation = app.recover();

  app.dashboardMountedRef.current = false;

  const updatesBeforeCompletion =
    app.calls.updates.length;

  pending.resolve(successfulRefresh());

  await operation;

  assert.equal(
    app.calls.updates.length,
    updatesBeforeCompletion
  );

  assert.equal(app.logRecoveryLockRef.current, false);
});
