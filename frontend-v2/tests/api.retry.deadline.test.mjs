import "./legacyAuthFixture.mjs";

import test from "node:test";
import assert from "node:assert/strict";

import { api } from "../src/api.js";

import {
  API_ERROR_CODES,
} from "../src/apiErrors.js";

import {
  waitForRetry,
} from "../src/apiBackoff.js";

import {
  API_RETRY_CONFIG,
} from "../src/apiRetryConfig.js";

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

  // Production retry budget uses performance.now().
  // Synchronize it with the controlled test clock.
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
// CATEGORY 1 - BACKOFF UTILITY
// ========================================

test(
  "Backoff waits for the configured delay",
  async (t) => {
    enableControlledTime(t);

    let completed = false;

    const operation = waitForRetry(500)
      .then(() => {
        completed = true;
      });

    await advanceTime(t, 499);

    assert.equal(completed, false);

    await advanceTime(t, 1);

    await operation;

    assert.equal(completed, true);
  }
);

test(
  "Zero backoff completes immediately",
  async () => {
    await waitForRetry(0);
  }
);

test(
  "Backoff rejects negative delay",
  async () => {
    await assert.rejects(
      waitForRetry(-1),
      RangeError
    );
  }
);

test(
  "Backoff rejects fractional delay",
  async () => {
    await assert.rejects(
      waitForRetry(1.5),
      RangeError
    );
  }
);

test(
  "Backoff rejects delay exceeding configured limit",
  async () => {
    await assert.rejects(
      waitForRetry(
        API_RETRY_CONFIG.MAX_DELAY_MS + 1
      ),
      RangeError
    );
  }
);

test(
  "Pre-cancelled backoff rejects immediately",
  async () => {
    const controller = new AbortController();

    controller.abort();

    await assert.rejects(
      waitForRetry(500, {
        signal: controller.signal,
      }),
      (error) => error.name === "AbortError"
    );
  }
);

test(
  "Cancellation interrupts pending backoff",
  async (t) => {
    enableControlledTime(t);

    const controller = new AbortController();

    const operation = waitForRetry(500, {
      signal: controller.signal,
    });

    const rejection = assert.rejects(
      operation,
      (error) => error.name === "AbortError"
    );

    await advanceTime(t, 200);

    controller.abort();

    await rejection;

    await advanceTime(t, 1000);
  }
);

test(
  "Backoff preserves custom cancellation reason",
  async (t) => {
    enableControlledTime(t);

    const controller = new AbortController();

    const reason = new Error(
      "Custom cancellation"
    );

    const operation = waitForRetry(500, {
      signal: controller.signal,
    });

    const rejection = assert.rejects(
      operation,
      (error) => error === reason
    );

    controller.abort(reason);

    await rejection;
  }
);

// ========================================
// CATEGORY 2 - PRODUCTION RETRY TIMING
// ========================================

test(
  "Production retry waits for full default backoff",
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

    const operation = api.health();

    await flushMicrotasks();

    assert.equal(calls.length, 1);

    await advanceTime(t, 499);

    assert.equal(calls.length, 1);

    await advanceTime(t, 1);

    const result = await operation;

    assert.equal(calls.length, 2);
    assert.equal(result.recovered, true);
  }
);

test(
  "Production retry respects server-requested delay",
  async (t) => {
    enableControlledTime(t);

    const calls = mockFetch(
      t,
      (_url, _options, attempt) => {
        if (attempt === 1) {
          return jsonResponse(
            {},
            503,
            {
              "Retry-After": "2",
            }
          );
        }

        return jsonResponse({
          recovered: true,
        });
      }
    );

    const operation = api.health();

    await flushMicrotasks();

    await advanceTime(t, 1999);

    assert.equal(calls.length, 1);

    await advanceTime(t, 1);

    const result = await operation;

    assert.equal(calls.length, 2);
    assert.equal(result.recovered, true);
  }
);

test(
  "Initial attempt and retry share one overall deadline",
  async (t) => {
    enableControlledTime(t);

    const firstAttempt = deferred();
    const secondAttempt = deferred();

    const calls = mockFetch(
      t,
      (_url, _options, attempt) => {
        return attempt === 1
          ? firstAttempt.promise
          : secondAttempt.promise;
      }
    );

    const operation = api.health();

    const rejection = assert.rejects(
      operation,
      (error) =>
        error.code ===
        API_ERROR_CODES.TIMEOUT_ERROR
    );

    await advanceTime(t, 10000);

    firstAttempt.resolve(
      jsonResponse({}, 503)
    );

    await flushMicrotasks();

    await advanceTime(t, 500);

    assert.equal(calls.length, 2);

    await advanceTime(t, 4499);

    assert.equal(
      calls[1].options.signal.aborted,
      false
    );

    await advanceTime(t, 1);

    await rejection;

    assert.equal(calls.length, 2);

    assert.equal(
      calls[1].options.signal.aborted,
      true
    );
  }
);

test(
  "Insufficient remaining budget suppresses retry",
  async (t) => {
    enableControlledTime(t);

    const firstAttempt = deferred();

    const calls = mockFetch(
      t,
      () => firstAttempt.promise
    );

    const operation = api.health();

    const rejection = assert.rejects(
      operation,
      (error) => error.status === 503
    );

    await advanceTime(t, 14000);

    firstAttempt.resolve(
      jsonResponse({}, 503)
    );

    await rejection;

    assert.equal(calls.length, 1);
  }
);

test(
  "Server delay exceeding remaining budget suppresses retry",
  async (t) => {
    enableControlledTime(t);

    const firstAttempt = deferred();

    const calls = mockFetch(
      t,
      () => firstAttempt.promise
    );

    const operation = api.health();

    const rejection = assert.rejects(
      operation,
      (error) => error.status === 503
    );

    await advanceTime(t, 10000);

    firstAttempt.resolve(
      jsonResponse(
        {},
        503,
        {
          "Retry-After": "5",
        }
      )
    );

    await rejection;

    assert.equal(calls.length, 1);
  }
);

test(
  "Initial request deadline expiry does not trigger retry",
  async (t) => {
    enableControlledTime(t);

    const pending = deferred();

    const calls = mockFetch(
      t,
      () => pending.promise
    );

    const operation = api.health();

    const rejection = assert.rejects(
      operation,
      (error) =>
        error.code ===
        API_ERROR_CODES.TIMEOUT_ERROR
    );

    await advanceTime(t, 15000);

    await rejection;

    await advanceTime(t, 5000);

    assert.equal(calls.length, 1);
  }
);

// ========================================
// CATEGORY 3 - PRODUCTION CANCELLATION
// ========================================

test(
  "Pre-cancelled GET never starts an attempt",
  async (t) => {
    const controller = new AbortController();

    controller.abort();

    const calls = mockFetch(
      t,
      () => jsonResponse({})
    );

    await assert.rejects(
      api.health({
        signal: controller.signal,
      }),
      (error) => error.name === "AbortError"
    );

    assert.equal(calls.length, 0);
  }
);

test(
  "Cancellation during initial attempt prevents retry",
  async (t) => {
    enableControlledTime(t);

    const controller = new AbortController();
    const pending = deferred();

    const calls = mockFetch(
      t,
      () => pending.promise
    );

    const operation = api.health({
      signal: controller.signal,
    });

    const rejection = assert.rejects(
      operation,
      (error) => error.name === "AbortError"
    );

    controller.abort();

    await rejection;

    pending.resolve(
      jsonResponse({}, 503)
    );

    await flushMicrotasks();

    await advanceTime(t, 1000);

    assert.equal(calls.length, 1);
  }
);

test(
  "Cancellation during retry backoff prevents second attempt",
  async (t) => {
    enableControlledTime(t);

    const controller = new AbortController();

    const calls = mockFetch(
      t,
      () => jsonResponse({}, 503)
    );

    const operation = api.health({
      signal: controller.signal,
    });

    const rejection = assert.rejects(
      operation,
      (error) => error.name === "AbortError"
    );

    await flushMicrotasks();

    await advanceTime(t, 200);

    controller.abort();

    await rejection;

    await advanceTime(t, 1000);

    assert.equal(calls.length, 1);
  }
);

test(
  "Cancellation during second attempt aborts transport",
  async (t) => {
    enableControlledTime(t);

    const controller = new AbortController();
    const pending = deferred();

    const calls = mockFetch(
      t,
      (_url, _options, attempt) => {
        if (attempt === 1) {
          return jsonResponse({}, 503);
        }

        return pending.promise;
      }
    );

    const operation = api.health({
      signal: controller.signal,
    });

    const rejection = assert.rejects(
      operation,
      (error) => error.name === "AbortError"
    );

    await flushMicrotasks();

    await advanceTime(t, 500);

    assert.equal(calls.length, 2);

    controller.abort();

    await rejection;

    await flushMicrotasks();

    assert.equal(
      calls[1].options.signal.aborted,
      true
    );

    await advanceTime(t, 1000);

    assert.equal(calls.length, 2);
  }
);

test(
  "Custom cancellation reason survives retry backoff",
  async (t) => {
    enableControlledTime(t);

    const controller = new AbortController();

    const reason = new Error(
      "User navigated away"
    );

    const calls = mockFetch(
      t,
      () => jsonResponse({}, 503)
    );

    const operation = api.health({
      signal: controller.signal,
    });

    const rejection = assert.rejects(
      operation,
      (error) => error === reason
    );

    await flushMicrotasks();

    controller.abort(reason);

    await rejection;

    await advanceTime(t, 1000);

    assert.equal(calls.length, 1);
  }
);

test(
  "Cancelled retry does not block a fresh GET",
  async (t) => {
    enableControlledTime(t);

    const controller = new AbortController();

    const calls = mockFetch(
      t,
      (_url, _options, attempt) => {
        if (attempt === 1) {
          return jsonResponse({}, 503);
        }

        return jsonResponse({
          fresh: true,
        });
      }
    );

    const operation = api.health({
      signal: controller.signal,
    });

    const rejection = assert.rejects(
      operation,
      (error) => error.name === "AbortError"
    );

    await flushMicrotasks();

    controller.abort();

    await rejection;

    const result = await api.health();

    assert.equal(result.fresh, true);
    assert.equal(calls.length, 2);

    await advanceTime(t, 1000);

    assert.equal(calls.length, 2);
  }
);

// ========================================
// CATEGORY 4 - REGISTRY CLEANUP
// ========================================

test(
  "Deadline failure releases registry for fresh request",
  async (t) => {
    enableControlledTime(t);

    const pending = deferred();

    const calls = mockFetch(
      t,
      (_url, _options, attempt) => {
        if (attempt === 1) {
          return pending.promise;
        }

        return jsonResponse({
          fresh: true,
        });
      }
    );

    const operation = api.health();

    const rejection = assert.rejects(
      operation,
      (error) =>
        error.code ===
        API_ERROR_CODES.TIMEOUT_ERROR
    );

    await advanceTime(t, 15000);

    await rejection;

    const result = await api.health();

    assert.equal(result.fresh, true);
    assert.equal(calls.length, 2);
  }
);

test(
  "Exhausted retry releases registry for fresh request",
  async (t) => {
    enableControlledTime(t);

    const calls = mockFetch(
      t,
      (_url, _options, attempt) => {
        if (attempt <= 2) {
          return jsonResponse({}, 503);
        }

        return jsonResponse({
          fresh: true,
        });
      }
    );

    const operation = api.health();

    const rejection = assert.rejects(
      operation,
      (error) => error.status === 503
    );

    await flushMicrotasks();

    await advanceTime(t, 500);

    await rejection;

    assert.equal(calls.length, 2);

    const result = await api.health();

    assert.equal(result.fresh, true);
    assert.equal(calls.length, 3);
  }
);