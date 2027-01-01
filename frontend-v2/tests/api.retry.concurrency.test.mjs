import "./legacyAuthFixture.mjs";

import test from "node:test";
import assert from "node:assert/strict";

import { api } from "../src/api.js";

import {
  createMutationTracker,
} from "../src/apiMutationTracker.js";

import {
  API_ERROR_CODES,
} from "../src/apiErrors.js";

// ========================================
// TEST HELPERS
// ========================================

function jsonResponse(
  data,
  status = 200,
  headers = {}
) {
  return new Response(
    JSON.stringify(data),
    {
      status,
      headers: {
        "Content-Type": "application/json",
        ...headers,
      },
    }
  );
}

function deferred() {
  let resolve;
  let reject;

  const promise = new Promise(
    (resolvePromise, rejectPromise) => {
      resolve = resolvePromise;
      reject = rejectPromise;
    }
  );

  return {
    promise,
    resolve,
    reject,
  };
}

function mockFetch(t, handler) {
  const originalFetch = globalThis.fetch;
  const calls = [];

  globalThis.fetch = async (
    url,
    options = {}
  ) => {
    calls.push({
      url,
      options,
    });

    return handler(
      url,
      options,
      calls.length
    );
  };

  t.after(() => {
    globalThis.fetch = originalFetch;
  });

  return calls;
}

function countRequests(
  calls,
  method,
  endpoint
) {
  return calls.filter((call) => {
    const actualMethod =
      call.options.method || "GET";

    return (
      actualMethod === method &&
      call.url === `/api${endpoint}`
    );
  }).length;
}

async function flushMicrotasks() {
  for (let index = 0; index < 30; index += 1) {
    await Promise.resolve();
  }
}

function enableControlledTime(t) {
  t.mock.timers.enable({
    apis: ["setTimeout", "Date"],
    now: 0,
  });

  t.mock.method(
    performance,
    "now",
    () => Date.now()
  );
}

async function advanceTime(t, milliseconds) {
  t.mock.timers.tick(milliseconds);

  await flushMicrotasks();
}

// ========================================
// CATEGORY 1 - MUTATION TRACKER
// ========================================

test(
  "Mutation tracker starts with no active mutations",
  () => {
    const tracker = createMutationTracker();

    assert.equal(
      tracker.getGeneration(),
      0
    );

    assert.equal(
      tracker.getActiveMutationCount(),
      0
    );

    assert.equal(
      tracker.hasActiveMutations(),
      false
    );
  }
);

test(
  "Read snapshot permits retry before any mutation",
  () => {
    const tracker = createMutationTracker();

    const snapshot = tracker.captureRead();

    assert.equal(
      tracker.canRetry(snapshot),
      true
    );
  }
);

test(
  "Beginning mutation invalidates older read snapshots",
  () => {
    const tracker = createMutationTracker();

    const snapshot = tracker.captureRead();

    const token = tracker.beginMutation();

    assert.equal(
      tracker.canRetry(snapshot),
      false
    );

    assert.equal(
      tracker.hasActiveMutations(),
      true
    );

    tracker.endMutation(token);
  }
);

test(
  "Completed mutation permanently invalidates older snapshots",
  () => {
    const tracker = createMutationTracker();

    const snapshot = tracker.captureRead();

    const token = tracker.beginMutation();

    tracker.endMutation(token);

    assert.equal(
      tracker.canRetry(snapshot),
      false
    );

    assert.equal(
      tracker.hasActiveMutations(),
      false
    );
  }
);

test(
  "Read started during mutation cannot retry after completion",
  () => {
    const tracker = createMutationTracker();

    const token = tracker.beginMutation();

    const snapshot = tracker.captureRead();

    assert.equal(
      snapshot.startedDuringMutation,
      true
    );

    assert.equal(
      tracker.canRetry(snapshot),
      false
    );

    tracker.endMutation(token);

    assert.equal(
      tracker.canRetry(snapshot),
      false
    );
  }
);

test(
  "New read after completed mutation permits retry",
  () => {
    const tracker = createMutationTracker();

    const token = tracker.beginMutation();

    tracker.endMutation(token);

    const snapshot = tracker.captureRead();

    assert.equal(
      tracker.canRetry(snapshot),
      true
    );
  }
);

test(
  "Overlapping mutations are tracked independently",
  () => {
    const tracker = createMutationTracker();

    const first = tracker.beginMutation();
    const second = tracker.beginMutation();

    assert.equal(
      tracker.getActiveMutationCount(),
      2
    );

    tracker.endMutation(first);

    assert.equal(
      tracker.getActiveMutationCount(),
      1
    );

    assert.equal(
      tracker.hasActiveMutations(),
      true
    );

    tracker.endMutation(second);

    assert.equal(
      tracker.getActiveMutationCount(),
      0
    );

    assert.equal(
      tracker.hasActiveMutations(),
      false
    );
  }
);

test(
  "Duplicate mutation completion cannot corrupt tracker",
  () => {
    const tracker = createMutationTracker();

    const token = tracker.beginMutation();

    assert.equal(
      tracker.endMutation(token),
      true
    );

    const generation = tracker.getGeneration();

    assert.equal(
      tracker.endMutation(token),
      false
    );

    assert.equal(
      tracker.getGeneration(),
      generation
    );

    assert.equal(
      tracker.getActiveMutationCount(),
      0
    );
  }
);

test(
  "Forged read snapshot cannot bypass mutation protection",
  () => {
    const tracker = createMutationTracker();

    const forgedSnapshot = {
      generation: tracker.getGeneration(),
      startedDuringMutation: false,
    };

    assert.equal(
      tracker.canRetry(forgedSnapshot),
      false
    );
  }
);

test(
  "Read snapshots cannot be reused across trackers",
  () => {
    const first = createMutationTracker();
    const second = createMutationTracker();

    const snapshot = first.captureRead();

    assert.equal(
      second.canRetry(snapshot),
      false
    );
  }
);

// ========================================
// CATEGORY 2 - SHARED RETRY EXECUTION
// ========================================

test(
  "Concurrent GET subscribers share one retry",
  async (t) => {
    enableControlledTime(t);

    const calls = mockFetch(
      t,
      (_url, _options, attempt) => {
        if (attempt === 1) {
          return jsonResponse({}, 503);
        }

        return jsonResponse({
          recovered: true,
        });
      }
    );

    const first = api.health();
    const second = api.health();
    const third = api.health();

    await flushMicrotasks();

    assert.equal(calls.length, 1);

    await advanceTime(t, 500);

    const results = await Promise.all([
      first,
      second,
      third,
    ]);

    assert.equal(calls.length, 2);

    for (const result of results) {
      assert.equal(
        result.recovered,
        true
      );
    }
  }
);

test(
  "Subscriber joining during backoff shares existing retry",
  async (t) => {
    enableControlledTime(t);

    const calls = mockFetch(
      t,
      (_url, _options, attempt) => {
        if (attempt === 1) {
          return jsonResponse({}, 503);
        }

        return jsonResponse({
          recovered: true,
        });
      }
    );

    const first = api.health();

    await flushMicrotasks();

    await advanceTime(t, 200);

    const second = api.health();

    assert.equal(calls.length, 1);

    await advanceTime(t, 300);

    const results = await Promise.all([
      first,
      second,
    ]);

    assert.equal(calls.length, 2);

    assert.deepEqual(
      results[0],
      results[1]
    );
  }
);

test(
  "Shared persistent failure reaches every subscriber",
  async (t) => {
    enableControlledTime(t);

    const calls = mockFetch(
      t,
      () => jsonResponse({}, 503)
    );

    const first = api.health();
    const second = api.health();

    const settled = Promise.allSettled([
      first,
      second,
    ]);

    await flushMicrotasks();

    await advanceTime(t, 500);

    const results = await settled;

    assert.equal(calls.length, 2);

    for (const result of results) {
      assert.equal(
        result.status,
        "rejected"
      );

      assert.equal(
        result.reason.status,
        503
      );
    }

    assert.equal(
      results[0].reason,
      results[1].reason
    );
  }
);

test(
  "Different endpoints maintain independent retry lifecycles",
  async (t) => {
    enableControlledTime(t);

    const endpointAttempts = new Map();

    const calls = mockFetch(
      t,
      (url) => {
        const attempts =
          (endpointAttempts.get(url) || 0) + 1;

        endpointAttempts.set(
          url,
          attempts
        );

        if (attempts === 1) {
          return jsonResponse({}, 503);
        }

        return jsonResponse({
          endpoint: url,
        });
      }
    );

    const health = api.health();
    const stats = api.alertStats();

    await flushMicrotasks();

    assert.equal(calls.length, 2);

    await advanceTime(t, 500);

    const results = await Promise.all([
      health,
      stats,
    ]);

    assert.equal(calls.length, 4);

    assert.equal(
      countRequests(
        calls,
        "GET",
        "/health"
      ),
      2
    );

    assert.equal(
      countRequests(
        calls,
        "GET",
        "/alerts/stats"
      ),
      2
    );

    assert.equal(
      results[0].endpoint,
      "/api/health"
    );

    assert.equal(
      results[1].endpoint,
      "/api/alerts/stats"
    );
  }
);

test(
  "Cancelling one subscriber preserves shared retry",
  async (t) => {
    enableControlledTime(t);

    const firstController =
      new AbortController();

    const secondController =
      new AbortController();

    const calls = mockFetch(
      t,
      (_url, _options, attempt) => {
        if (attempt === 1) {
          return jsonResponse({}, 503);
        }

        return jsonResponse({
          recovered: true,
        });
      }
    );

    const first = api.health({
      signal: firstController.signal,
    });

    const second = api.health({
      signal: secondController.signal,
    });

    const rejection = assert.rejects(
      first,
      (error) => error.name === "AbortError"
    );

    await flushMicrotasks();

    firstController.abort();

    await rejection;

    await advanceTime(t, 500);

    const result = await second;

    assert.equal(calls.length, 2);

    assert.equal(
      result.recovered,
      true
    );
  }
);

test(
  "Cancelling all subscribers prevents shared retry",
  async (t) => {
    enableControlledTime(t);

    const firstController =
      new AbortController();

    const secondController =
      new AbortController();

    const calls = mockFetch(
      t,
      () => jsonResponse({}, 503)
    );

    const first = api.health({
      signal: firstController.signal,
    });

    const second = api.health({
      signal: secondController.signal,
    });

    const settled = Promise.allSettled([
      first,
      second,
    ]);

    await flushMicrotasks();

    firstController.abort();
    secondController.abort();

    const results = await settled;

    await advanceTime(t, 1000);

    assert.equal(calls.length, 1);

    for (const result of results) {
      assert.equal(
        result.status,
        "rejected"
      );

      assert.equal(
        result.reason.name,
        "AbortError"
      );
    }
  }
);

test(
  "Subscriber without signal keeps shared retry active",
  async (t) => {
    enableControlledTime(t);

    const controller =
      new AbortController();

    const calls = mockFetch(
      t,
      (_url, _options, attempt) => {
        if (attempt === 1) {
          return jsonResponse({}, 503);
        }

        return jsonResponse({
          recovered: true,
        });
      }
    );

    const cancellable = api.health({
      signal: controller.signal,
    });

    const persistent = api.health();

    const rejection = assert.rejects(
      cancellable,
      (error) => error.name === "AbortError"
    );

    await flushMicrotasks();

    controller.abort();

    await rejection;

    await advanceTime(t, 500);

    const result = await persistent;

    assert.equal(calls.length, 2);

    assert.equal(
      result.recovered,
      true
    );
  }
);

// ========================================
// CATEGORY 3 - MUTATION BOUNDARY SAFETY
// ========================================

test(
  "Mutation during backoff suppresses stale retry",
  async (t) => {
    enableControlledTime(t);

    const calls = mockFetch(
      t,
      (_url, options) => {
        if (options.method === "POST") {
          return jsonResponse({
            alert_id: 1,
            status: "ACKNOWLEDGED",
          });
        }

        return jsonResponse({}, 503);
      }
    );

    const read = api.health();

    const rejection = assert.rejects(
      read,
      (error) => error.status === 503
    );

    await flushMicrotasks();

    await advanceTime(t, 200);

    await api.acknowledgeAlert(1);

    await advanceTime(t, 300);

    await rejection;

    assert.equal(
      countRequests(
        calls,
        "GET",
        "/health"
      ),
      1
    );

    assert.equal(
      countRequests(
        calls,
        "POST",
        "/alerts/1/acknowledge"
      ),
      1
    );
  }
);

test(
  "Mutation before initial GET failure suppresses retry",
  async (t) => {
    enableControlledTime(t);

    const pendingRead = deferred();

    const calls = mockFetch(
      t,
      (_url, options) => {
        if (options.method === "POST") {
          return jsonResponse({
            alert_id: 1,
            status: "ACKNOWLEDGED",
          });
        }

        return pendingRead.promise;
      }
    );

    const read = api.health();

    const rejection = assert.rejects(
      read,
      (error) => error.status === 503
    );

    await api.acknowledgeAlert(1);

    pendingRead.resolve(
      jsonResponse({}, 503)
    );

    await flushMicrotasks();

    await advanceTime(t, 1000);

    await rejection;

    assert.equal(
      countRequests(
        calls,
        "GET",
        "/health"
      ),
      1
    );
  }
);

test(
  "GET started during active mutation cannot retry",
  async (t) => {
    enableControlledTime(t);

    const pendingMutation = deferred();

    const calls = mockFetch(
      t,
      (_url, options) => {
        if (options.method === "POST") {
          return pendingMutation.promise;
        }

        return jsonResponse({}, 503);
      }
    );

    const mutation = api.acknowledgeAlert(1);

    const read = api.health();

    const rejection = assert.rejects(
      read,
      (error) => error.status === 503
    );

    await flushMicrotasks();

    await advanceTime(t, 1000);

    await rejection;

    assert.equal(
      countRequests(
        calls,
        "GET",
        "/health"
      ),
      1
    );

    pendingMutation.resolve(
      jsonResponse({
        alert_id: 1,
        status: "ACKNOWLEDGED",
      })
    );

    await mutation;
  }
);

test(
  "Read started during mutation remains ineligible after completion",
  async (t) => {
    enableControlledTime(t);

    const pendingMutation = deferred();
    const pendingRead = deferred();

    const calls = mockFetch(
      t,
      (_url, options) => {
        if (options.method === "POST") {
          return pendingMutation.promise;
        }

        return pendingRead.promise;
      }
    );

    const mutation = api.acknowledgeAlert(1);

    const read = api.health();

    const rejection = assert.rejects(
      read,
      (error) => error.status === 503
    );

    pendingMutation.resolve(
      jsonResponse({
        alert_id: 1,
        status: "ACKNOWLEDGED",
      })
    );

    await mutation;

    pendingRead.resolve(
      jsonResponse({}, 503)
    );

    await flushMicrotasks();

    await advanceTime(t, 1000);

    await rejection;

    assert.equal(
      countRequests(
        calls,
        "GET",
        "/health"
      ),
      1
    );
  }
);

test(
  "Failed mutation also invalidates earlier retry generation",
  async (t) => {
    enableControlledTime(t);

    const calls = mockFetch(
      t,
      (_url, options) => {
        if (options.method === "POST") {
          return jsonResponse({}, 500);
        }

        return jsonResponse({}, 503);
      }
    );

    const read = api.health();

    const rejection = assert.rejects(
      read,
      (error) => error.status === 503
    );

    await flushMicrotasks();

    await assert.rejects(
      api.acknowledgeAlert(1),
      (error) => error.status === 500
    );

    await advanceTime(t, 500);

    await rejection;

    assert.equal(
      countRequests(
        calls,
        "GET",
        "/health"
      ),
      1
    );

    assert.equal(
      countRequests(
        calls,
        "POST",
        "/alerts/1/acknowledge"
      ),
      1
    );
  }
);

test(
  "Fresh GET after mutation can retry normally",
  async (t) => {
    enableControlledTime(t);

    let getAttempts = 0;

    const calls = mockFetch(
      t,
      (_url, options) => {
        if (options.method === "POST") {
          return jsonResponse({
            alert_id: 1,
            status: "ACKNOWLEDGED",
          });
        }

        getAttempts += 1;

        if (getAttempts === 1) {
          return jsonResponse({}, 503);
        }

        return jsonResponse({
          fresh: true,
        });
      }
    );

    await api.acknowledgeAlert(1);

    const read = api.health();

    await flushMicrotasks();

    await advanceTime(t, 500);

    const result = await read;

    assert.equal(
      result.fresh,
      true
    );

    assert.equal(
      countRequests(
        calls,
        "GET",
        "/health"
      ),
      2
    );
  }
);

test(
  "Fresh GET after failed mutation can retry normally",
  async (t) => {
    enableControlledTime(t);

    let getAttempts = 0;

    const calls = mockFetch(
      t,
      (_url, options) => {
        if (options.method === "POST") {
          throw new TypeError(
            "Simulated mutation failure"
          );
        }

        getAttempts += 1;

        if (getAttempts === 1) {
          return jsonResponse({}, 503);
        }

        return jsonResponse({
          fresh: true,
        });
      }
    );

    await assert.rejects(
      api.acknowledgeAlert(1),
      (error) =>
        error.code ===
          API_ERROR_CODES.NETWORK_ERROR &&
        error.outcomeUnknown === true
    );

    const read = api.health();

    await flushMicrotasks();

    await advanceTime(t, 500);

    const result = await read;

    assert.equal(
      result.fresh,
      true
    );

    assert.equal(
      countRequests(
        calls,
        "GET",
        "/health"
      ),
      2
    );

    assert.equal(
      countRequests(
        calls,
        "POST",
        "/alerts/1/acknowledge"
      ),
      1
    );
  }
);

test(
  "Old retry cleanup cannot remove newer shared GET",
  async (t) => {
    enableControlledTime(t);

    const pendingFreshRead = deferred();

    let getAttempts = 0;

    const calls = mockFetch(
      t,
      (_url, options) => {
        if (options.method === "POST") {
          return jsonResponse({
            alert_id: 1,
            status: "ACKNOWLEDGED",
          });
        }

        getAttempts += 1;

        if (getAttempts === 1) {
          return jsonResponse({}, 503);
        }

        return pendingFreshRead.promise;
      }
    );

    const oldRead = api.health();

    const rejection = assert.rejects(
      oldRead,
      (error) => error.status === 503
    );

    await flushMicrotasks();

    await api.acknowledgeAlert(1);

    const freshRead = api.health();

    await flushMicrotasks();

    await advanceTime(t, 500);

    await rejection;

    const additionalSubscriber =
      api.health();

    assert.equal(
      countRequests(
        calls,
        "GET",
        "/health"
      ),
      2
    );

    pendingFreshRead.resolve(
      jsonResponse({
        fresh: true,
      })
    );

    const results = await Promise.all([
      freshRead,
      additionalSubscriber,
    ]);

    assert.deepEqual(
      results[0],
      results[1]
    );

    assert.equal(
      results[0].fresh,
      true
    );

    assert.equal(
      countRequests(
        calls,
        "GET",
        "/health"
      ),
      2
    );
  }
);

// ========================================
// CATEGORY 4 - OVERLAPPING MUTATIONS
// ========================================

test(
  "Completing one mutation does not enable retries while another remains active",
  async (t) => {
    enableControlledTime(t);

    const firstMutation = deferred();
    const secondMutation = deferred();

    const calls = mockFetch(
      t,
      (url, options) => {
        if (options.method === "POST") {
          if (
            url ===
            "/api/alerts/1/acknowledge"
          ) {
            return firstMutation.promise;
          }

          return secondMutation.promise;
        }

        return jsonResponse({}, 503);
      }
    );

    const first = api.acknowledgeAlert(1);
    const second = api.resolveAlert(2);

    firstMutation.resolve(
      jsonResponse({
        alert_id: 1,
        status: "ACKNOWLEDGED",
      })
    );

    await first;

    const read = api.health();

    const rejection = assert.rejects(
      read,
      (error) => error.status === 503
    );

    await flushMicrotasks();

    await advanceTime(t, 1000);

    await rejection;

    assert.equal(
      countRequests(
        calls,
        "GET",
        "/health"
      ),
      1
    );

    secondMutation.resolve(
      jsonResponse({
        alert_id: 2,
        status: "RESOLVED",
      })
    );

    await second;
  }
);

test(
  "Retries resume after all overlapping mutations settle",
  async (t) => {
    enableControlledTime(t);

    const firstMutation = deferred();
    const secondMutation = deferred();

    let getAttempts = 0;

    const calls = mockFetch(
      t,
      (url, options) => {
        if (options.method === "POST") {
          if (
            url ===
            "/api/alerts/1/acknowledge"
          ) {
            return firstMutation.promise;
          }

          return secondMutation.promise;
        }

        getAttempts += 1;

        if (getAttempts === 1) {
          return jsonResponse({}, 503);
        }

        return jsonResponse({
          recovered: true,
        });
      }
    );

    const first = api.acknowledgeAlert(1);
    const second = api.resolveAlert(2);

    firstMutation.resolve(
      jsonResponse({
        alert_id: 1,
        status: "ACKNOWLEDGED",
      })
    );

    secondMutation.resolve(
      jsonResponse({
        alert_id: 2,
        status: "RESOLVED",
      })
    );

    await Promise.all([
      first,
      second,
    ]);

    const read = api.health();

    await flushMicrotasks();

    await advanceTime(t, 500);

    const result = await read;

    assert.equal(
      result.recovered,
      true
    );

    assert.equal(
      countRequests(
        calls,
        "GET",
        "/health"
      ),
      2
    );

    assert.equal(
      calls.filter(
        (call) =>
          call.options.method === "POST"
      ).length,
      2
    );
  }
);