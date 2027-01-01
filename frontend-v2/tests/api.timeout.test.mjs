import "./legacyAuthFixture.mjs";

import test from "node:test";
import assert from "node:assert/strict";

import {
  api,
  isAbortError,
} from "../src/api.js";

import {
  ApiError,
  API_ERROR_CODES,
} from "../src/apiErrors.js";

import {
  API_TIMEOUTS,
  getRequestTimeout,
  isValidTimeout,
  isTimeoutEnabled,
} from "../src/apiConfig.js";

import {
  executeWithTimeout,
  RequestDeadlineError,
} from "../src/apiTimeout.js";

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

  return {
    promise,
    resolve,
    reject,
  };
}

function jsonResponse(data, status = 200) {
  return new Response(
    JSON.stringify(data),
    {
      status,
      headers: {
        "Content-Type": "application/json",
      },
    }
  );
}

function mockFetch(t, handler) {
  const originalFetch = globalThis.fetch;

  const calls = [];

  globalThis.fetch = async (
    url,
    options = {}
  ) => {
    const call = {
      url: String(url),
      method: options.method || "GET",
      options,
    };

    calls.push(call);

    return handler(call, calls.length);
  };

  t.after(() => {
    globalThis.fetch = originalFetch;
  });

  return calls;
}

function enableMockTimers(t) {
  t.mock.timers.enable({
    apis: ["setTimeout"],
  });
}

function assertTimeoutError(
  error,
  {
    method = "GET",
    endpoint,
    outcomeUnknown = false,
  } = {}
) {
  assert.ok(error instanceof ApiError);

  assert.equal(error.name, "ApiError");

  assert.equal(
    error.code,
    API_ERROR_CODES.TIMEOUT_ERROR
  );

  assert.equal(error.status, null);

  assert.equal(error.method, method);

  assert.equal(error.retryable, false);

  assert.equal(
    error.outcomeUnknown,
    outcomeUnknown
  );

  assert.equal(error.retryAfterMs, null);

  if (endpoint !== undefined) {
    assert.equal(error.endpoint, endpoint);
  }

  if (outcomeUnknown) {
    assert.match(
      error.message,
      /operation could not be confirmed/i
    );
  }

  return true;
}

function createLogFile() {
  return new File(
    [
      "LOGIN_FAILED user=admin ip=192.168.1.10",
    ],
    "sample.log",
    {
      type: "text/plain",
    }
  );
}

function createMlFile() {
  return new File(
    [
      "user,computer,event\nadmin,PC01,login",
    ],
    "sample.csv",
    {
      type: "text/csv",
    }
  );
}

// ============================================================
// CATEGORY 1: TIMEOUT CONFIGURATION
// ============================================================

// TEST 1

test(
  "Timeout configuration is immutable and uses approved values",
  () => {
    assert.equal(
      Object.isFrozen(API_TIMEOUTS),
      true
    );

    assert.equal(
      API_TIMEOUTS.GET_TIMEOUT_MS,
      15000
    );

    assert.equal(
      API_TIMEOUTS.MUTATION_TIMEOUT_MS,
      30000
    );

    assert.equal(
      API_TIMEOUTS.LOG_ANALYSIS_TIMEOUT_MS,
      0
    );

    assert.equal(
      API_TIMEOUTS.ML_ANALYSIS_TIMEOUT_MS,
      0
    );
  }
);

// TEST 2

test(
  "Read-only API endpoints use the 15-second deadline",
  () => {
    const endpoints = [
      "/health",
      "/alerts/stats",
      "/alerts?limit=10",
      "/alerts/1",
      "/incidents",
      "/ml-alerts",
      "/ml-alerts/stats",
      "/ml-alerts/1",
    ];

    for (const endpoint of endpoints) {
      assert.equal(
        getRequestTimeout(endpoint, "GET"),
        15000
      );
    }

    assert.equal(
      getRequestTimeout("/health", "HEAD"),
      15000
    );

    assert.equal(
      getRequestTimeout("/health", "OPTIONS"),
      15000
    );
  }
);

// TEST 3

test(
  "Standard mutations use the 30-second deadline",
  () => {
    assert.equal(
      getRequestTimeout(
        "/alerts/1/acknowledge",
        "POST"
      ),
      30000
    );

    assert.equal(
      getRequestTimeout(
        "/alerts/1/resolve",
        "POST"
      ),
      30000
    );

    assert.equal(
      getRequestTimeout(
        "/incidents/INC-001/status",
        "PATCH"
      ),
      30000
    );
  }
);

// TEST 4

test(
  "Analysis POST endpoints have disabled deadlines",
  () => {
    assert.equal(
      getRequestTimeout(
        "/logs/analyze",
        "POST"
      ),
      0
    );

    assert.equal(
      getRequestTimeout(
        "/ml-detection/analyze",
        "POST"
      ),
      0
    );

    assert.equal(
      getRequestTimeout(
        "/logs/analyze",
        "GET"
      ),
      15000
    );
  }
);

// TEST 5

test(
  "Timeout policy normalizes methods and endpoint paths",
  () => {
    assert.equal(
      getRequestTimeout(
        "/logs/analyze/",
        "post"
      ),
      0
    );

    assert.equal(
      getRequestTimeout(
        "/ml-detection/analyze?format=csv",
        "POST"
      ),
      0
    );

    assert.equal(
      getRequestTimeout(
        "/alerts?limit=10",
        " get "
      ),
      15000
    );
  }
);

// TEST 6

test(
  "Invalid timeout configurations are rejected",
  () => {
    const invalidValues = [
      -1,
      NaN,
      Infinity,
      1.5,
      "15000",
      null,
      2147483648,
    ];

    for (const value of invalidValues) {
      assert.equal(
        isValidTimeout(value),
        false
      );
    }

    assert.equal(isValidTimeout(0), true);

    assert.equal(
      isValidTimeout(15000),
      true
    );

    assert.equal(
      isTimeoutEnabled(0),
      false
    );

    assert.equal(
      isTimeoutEnabled(15000),
      true
    );

    assert.throws(
      () => isTimeoutEnabled(-1),
      RangeError
    );

    assert.throws(
      () => getRequestTimeout(""),
      TypeError
    );

    assert.throws(
      () => getRequestTimeout(
        "https://example.com"
      ),
      TypeError
    );
  }
);

// ============================================================
// CATEGORY 2: GET DEADLINE ENFORCEMENT
// ============================================================

// TEST 7

test(
  "Pending GET expires at the configured 15-second deadline",
  async (t) => {
    enableMockTimers(t);

    const calls = mockFetch(
      t,
      () => new Promise(() => {})
    );

    const pending = api.health();

    const verification = assert.rejects(
      pending,
      (error) => assertTimeoutError(
        error,
        {
          endpoint: "/health",
        }
      )
    );

    t.mock.timers.tick(14999);

    assert.equal(
      calls[0].options.signal.aborted,
      false
    );

    t.mock.timers.tick(1);

    await verification;

    assert.equal(calls.length, 1);

    assert.equal(
      calls[0].options.signal.aborted,
      true
    );
  }
);

// TEST 8

test(
  "GET deadline includes response-body parsing",
  async (t) => {
    enableMockTimers(t);

    let bodyReadCount = 0;

    const calls = mockFetch(
      t,
      () => ({
        ok: true,
        status: 200,

        json() {
          bodyReadCount += 1;

          return new Promise(() => {});
        },
      })
    );

    const pending = api.alertStats();

    const verification = assert.rejects(
      pending,
      (error) => assertTimeoutError(
        error,
        {
          endpoint: "/alerts/stats",
        }
      )
    );

    await Promise.resolve();
    await Promise.resolve();

    assert.equal(bodyReadCount, 1);

    t.mock.timers.tick(15000);

    await verification;

    assert.equal(calls.length, 1);

    assert.equal(
      calls[0].options.signal.aborted,
      true
    );
  }
);

// TEST 9

test(
  "GET completing before its deadline returns data",
  async (t) => {
    enableMockTimers(t);

    const response = deferred();

    const calls = mockFetch(
      t,
      () => response.promise
    );

    const pending = api.health();

    t.mock.timers.tick(14999);

    response.resolve(
      jsonResponse({
        status: "healthy",
      })
    );

    assert.deepEqual(
      await pending,
      {
        status: "healthy",
      }
    );

    t.mock.timers.tick(60000);

    assert.equal(
      calls[0].options.signal.aborted,
      false
    );

    assert.equal(calls.length, 1);
  }
);

// TEST 10

test(
  "Filtered GET timeout does not expose query parameters",
  async (t) => {
    enableMockTimers(t);

    const calls = mockFetch(
      t,
      () => new Promise(() => {})
    );

    const pending = api.listAlerts({
      sourceIp: "192.168.1.10",
      severity: "HIGH",
    });

    const verification = assert.rejects(
      pending,
      (error) => {
        assertTimeoutError(error, {
          endpoint: "/alerts",
        });

        assert.doesNotMatch(
          error.message,
          /192\.168\.1\.10/
        );

        return true;
      }
    );

    t.mock.timers.tick(15000);

    await verification;

    assert.equal(calls.length, 1);

    assert.match(
      calls[0].url,
      /source_ip=192\.168\.1\.10/
    );
  }
);

// ============================================================
// CATEGORY 3: MUTATION DEADLINE ENFORCEMENT
// ============================================================

// TEST 11

test(
  "Acknowledgement expires after 30 seconds without retry",
  async (t) => {
    enableMockTimers(t);

    const calls = mockFetch(
      t,
      () => new Promise(() => {})
    );

    const pending = api.acknowledgeAlert(1);

    const verification = assert.rejects(
      pending,
      (error) => assertTimeoutError(
        error,
        {
          method: "POST",
          endpoint: "/alerts/1/acknowledge",
          outcomeUnknown: true,
        }
      )
    );

    t.mock.timers.tick(29999);

    assert.equal(
      calls[0].options.signal.aborted,
      false
    );

    t.mock.timers.tick(1);

    await verification;

    assert.equal(calls.length, 1);

    assert.equal(calls[0].method, "POST");

    assert.equal(
      calls[0].options.signal.aborted,
      true
    );
  }
);

// TEST 12

test(
  "Resolution timeout marks mutation outcome unknown",
  async (t) => {
    enableMockTimers(t);

    const calls = mockFetch(
      t,
      () => new Promise(() => {})
    );

    const pending = api.resolveAlert(1);

    const verification = assert.rejects(
      pending,
      (error) => assertTimeoutError(
        error,
        {
          method: "POST",
          endpoint: "/alerts/1/resolve",
          outcomeUnknown: true,
        }
      )
    );

    t.mock.timers.tick(30000);

    await verification;

    assert.equal(calls.length, 1);

    assert.equal(calls[0].method, "POST");
  }
);

// TEST 13

test(
  "Incident PATCH timeout is uncertain and never retried",
  async (t) => {
    enableMockTimers(t);

    const calls = mockFetch(
      t,
      () => new Promise(() => {})
    );

    const pending =
      api.updateIncidentStatus(
        "INC-001",
        "RESOLVED"
      );

    const verification = assert.rejects(
      pending,
      (error) => assertTimeoutError(
        error,
        {
          method: "PATCH",
          endpoint:
            "/incidents/INC-001/status",
          outcomeUnknown: true,
        }
      )
    );

    t.mock.timers.tick(30000);

    await verification;

    assert.equal(calls.length, 1);

    assert.equal(calls[0].method, "PATCH");

    assert.deepEqual(
      JSON.parse(calls[0].options.body),
      {
        status: "RESOLVED",
      }
    );
  }
);

// ============================================================
// CATEGORY 4: LONG-RUNNING UPLOAD PROTECTION
// ============================================================

// TEST 14

test(
  "Log analysis remains active beyond standard deadlines",
  async (t) => {
    enableMockTimers(t);

    const response = deferred();

    const calls = mockFetch(
      t,
      () => response.promise
    );

    let settled = false;

    const pending = api.analyzeLogFile(
      createLogFile()
    ).finally(() => {
      settled = true;
    });

    t.mock.timers.tick(120000);

    await Promise.resolve();
    await Promise.resolve();

    assert.equal(settled, false);

    assert.equal(calls.length, 1);

    assert.ok(
      calls[0].options.signal instanceof AbortSignal
    );

    assert.equal(
      calls[0].options.signal.aborted,
      false
    );

    response.resolve(
      jsonResponse({
        alerts_found: 2,
      })
    );

    assert.deepEqual(
      await pending,
      {
        alerts_found: 2,
      }
    );
  }
);

// TEST 15

test(
  "ML analysis remains active beyond standard deadlines",
  async (t) => {
    enableMockTimers(t);

    const response = deferred();

    const calls = mockFetch(
      t,
      () => response.promise
    );

    let settled = false;

    const pending = api.analyzeMlFile(
      createMlFile()
    ).finally(() => {
      settled = true;
    });

    t.mock.timers.tick(120000);

    await Promise.resolve();
    await Promise.resolve();

    assert.equal(settled, false);

    assert.equal(calls.length, 1);

    assert.ok(
      calls[0].options.signal instanceof AbortSignal
    );

    assert.equal(
      calls[0].options.signal.aborted,
      false
    );

    response.resolve(
      jsonResponse({
        status: "success",
        alerts_saved: 3,
      })
    );

    assert.deepEqual(
      await pending,
      {
        status: "success",
        alerts_saved: 3,
      }
    );
  }
);

// ============================================================
// CATEGORY 5: SHARED REQUEST CONCURRENCY
// ============================================================

// TEST 16

test(
  "Concurrent GET subscribers share one timeout failure",
  async (t) => {
    enableMockTimers(t);

    const calls = mockFetch(
      t,
      () => new Promise(() => {})
    );

    const first = api.health();

    const second = api.health();

    const resultsPromise =
      Promise.allSettled([
        first,
        second,
      ]);

    assert.equal(calls.length, 1);

    t.mock.timers.tick(15000);

    const results = await resultsPromise;

    assert.equal(
      results[0].status,
      "rejected"
    );

    assert.equal(
      results[1].status,
      "rejected"
    );

    assertTimeoutError(
      results[0].reason,
      {
        endpoint: "/health",
      }
    );

    assert.strictEqual(
      results[0].reason,
      results[1].reason
    );

    assert.equal(calls.length, 1);
  }
);

// TEST 17

test(
  "Late subscriber inherits remaining shared deadline",
  async (t) => {
    enableMockTimers(t);

    const calls = mockFetch(
      t,
      () => new Promise(() => {})
    );

    const first = api.health();

    t.mock.timers.tick(10000);

    const second = api.health();

    const resultsPromise =
      Promise.allSettled([
        first,
        second,
      ]);

    assert.equal(calls.length, 1);

    t.mock.timers.tick(4999);

    assert.equal(
      calls[0].options.signal.aborted,
      false
    );

    t.mock.timers.tick(1);

    const results = await resultsPromise;

    for (const result of results) {
      assert.equal(
        result.status,
        "rejected"
      );

      assertTimeoutError(
        result.reason,
        {
          endpoint: "/health",
        }
      );
    }

    assert.equal(calls.length, 1);
  }
);

// TEST 18

test(
  "Different endpoints maintain independent deadlines",
  async (t) => {
    enableMockTimers(t);

    const calls = mockFetch(
      t,
      () => new Promise(() => {})
    );

    const first = api.health();

    const firstVerification =
      assert.rejects(
        first,
        (error) => assertTimeoutError(
          error,
          {
            endpoint: "/health",
          }
        )
      );

    t.mock.timers.tick(5000);

    const second = api.alertStats();

    const secondVerification =
      assert.rejects(
        second,
        (error) => assertTimeoutError(
          error,
          {
            endpoint: "/alerts/stats",
          }
        )
      );

    t.mock.timers.tick(10000);

    await firstVerification;

    assert.equal(
      calls[0].options.signal.aborted,
      true
    );

    assert.equal(
      calls[1].options.signal.aborted,
      false
    );

    t.mock.timers.tick(5000);

    await secondVerification;

    assert.equal(
      calls[1].options.signal.aborted,
      true
    );

    assert.equal(calls.length, 2);
  }
);

// TEST 19

test(
  "Cancelling one subscriber preserves another until timeout",
  async (t) => {
    enableMockTimers(t);

    const calls = mockFetch(
      t,
      () => new Promise(() => {})
    );

    const controllerA =
      new AbortController();

    const controllerB =
      new AbortController();

    const first = api.health({
      signal: controllerA.signal,
    });

    const second = api.health({
      signal: controllerB.signal,
    });

    const firstVerification =
      assert.rejects(
        first,
        {
          name: "AbortError",
        }
      );

    const secondVerification =
      assert.rejects(
        second,
        (error) => assertTimeoutError(
          error,
          {
            endpoint: "/health",
          }
        )
      );

    controllerA.abort();

    await firstVerification;

    assert.equal(
      calls[0].options.signal.aborted,
      false
    );

    t.mock.timers.tick(15000);

    await secondVerification;

    assert.equal(calls.length, 1);

    assert.equal(
      calls[0].options.signal.aborted,
      true
    );
  }
);

// ============================================================
// CATEGORY 6: CANCELLATION HANDLING
// ============================================================

// TEST 20

test(
  "External cancellation remains distinct from deadline expiry",
  async (t) => {
    enableMockTimers(t);

    const calls = mockFetch(
      t,
      () => new Promise(() => {})
    );

    const controller =
      new AbortController();

    const pending = api.health({
      signal: controller.signal,
    });

    const verification = assert.rejects(
      pending,
      (error) => {
        assert.equal(
          isAbortError(error),
          true
        );

        assert.equal(
          error instanceof ApiError,
          false
        );

        return true;
      }
    );

    t.mock.timers.tick(5000);

    controller.abort();

    await verification;

    assert.equal(
      calls[0].options.signal.aborted,
      true
    );

    assert.equal(calls.length, 1);
  }
);

// TEST 21

test(
  "Custom cancellation reason is preserved",
  async (t) => {
    enableMockTimers(t);

    mockFetch(
      t,
      () => new Promise(() => {})
    );

    const controller =
      new AbortController();

    const reason = new Error(
      "Superseded dashboard refresh"
    );

    const pending = api.health({
      signal: controller.signal,
    });

    const verification = assert.rejects(
      pending,
      (error) => error === reason
    );

    controller.abort(reason);

    await verification;
  }
);

// TEST 22

test(
  "Pre-cancelled GET never starts an HTTP request",
  async (t) => {
    enableMockTimers(t);

    const calls = mockFetch(
      t,
      () => jsonResponse({
        status: "healthy",
      })
    );

    const controller =
      new AbortController();

    controller.abort();

    await assert.rejects(
      api.health({
        signal: controller.signal,
      }),
      {
        name: "AbortError",
      }
    );

    assert.equal(calls.length, 0);
  }
);

// ============================================================
// CATEGORY 7: CLEANUP AND RECOVERY
// ============================================================

// TEST 23

test(
  "Timed-out GET is removed from the request registry",
  async (t) => {
    enableMockTimers(t);

    const calls = mockFetch(
      t,
      (_, count) => {
        if (count === 1) {
          return new Promise(() => {});
        }

        return jsonResponse({
          status: "recovered",
        });
      }
    );

    const pending = api.health();

    const verification = assert.rejects(
      pending,
      (error) => assertTimeoutError(
        error,
        {
          endpoint: "/health",
        }
      )
    );

    t.mock.timers.tick(15000);

    await verification;

    assert.deepEqual(
      await api.health(),
      {
        status: "recovered",
      }
    );

    assert.equal(calls.length, 2);
  }
);

// TEST 24

test(
  "Mutation timeout releases request-manager mutation tracking",
  async (t) => {
    enableMockTimers(t);

    const healthResponse = deferred();

    const calls = mockFetch(
      t,
      (call) => {
        if (call.method === "POST") {
          return new Promise(() => {});
        }

        return healthResponse.promise;
      }
    );

    const mutation =
      api.acknowledgeAlert(1);

    const verification = assert.rejects(
      mutation,
      (error) => assertTimeoutError(
        error,
        {
          method: "POST",
          endpoint:
            "/alerts/1/acknowledge",
          outcomeUnknown: true,
        }
      )
    );

    t.mock.timers.tick(30000);

    await verification;

    const first = api.health();

    const second = api.health();

    assert.equal(calls.length, 2);

    healthResponse.resolve(
      jsonResponse({
        status: "healthy",
      })
    );

    const results = await Promise.all([
      first,
      second,
    ]);

    assert.deepEqual(
      results[0],
      results[1]
    );

    assert.equal(calls.length, 2);
  }
);

// TEST 25

test(
  "Late response from timed-out GET cannot replace newer data",
  async (t) => {
    enableMockTimers(t);

    const oldResponse = deferred();

    const newResponse = deferred();

    const calls = mockFetch(
      t,
      (_, count) => {
        return count === 1
          ? oldResponse.promise
          : newResponse.promise;
      }
    );

    const first = api.health();

    const verification = assert.rejects(
      first,
      (error) => assertTimeoutError(
        error,
        {
          endpoint: "/health",
        }
      )
    );

    t.mock.timers.tick(15000);

    await verification;

    const second = api.health();

    oldResponse.resolve(
      jsonResponse({
        status: "stale",
      })
    );

    await Promise.resolve();
    await Promise.resolve();

    const third = api.health();

    assert.equal(calls.length, 2);

    newResponse.resolve(
      jsonResponse({
        status: "fresh",
      })
    );

    const results = await Promise.all([
      second,
      third,
    ]);

    assert.deepEqual(
      results,
      [
        { status: "fresh" },
        { status: "fresh" },
      ]
    );

    assert.equal(calls.length, 2);
  }
);

// TEST 26

test(
  "Timeout utility preserves deadline reason and ignores late rejection",
  async (t) => {
    enableMockTimers(t);

    const operation = deferred();

    let internalSignal;

    const pending = executeWithTimeout(
      (signal) => {
        internalSignal = signal;

        return operation.promise;
      },
      {
        timeoutMs: 100,
      }
    );

    const verification = assert.rejects(
      pending,
      (error) => {
        assert.ok(
          error instanceof
            RequestDeadlineError
        );

        assert.equal(
          error.timeoutMs,
          100
        );

        assert.strictEqual(
          internalSignal.reason,
          error
        );

        return true;
      }
    );

    t.mock.timers.tick(100);

    await verification;

    assert.equal(
      internalSignal.aborted,
      true
    );

    operation.reject(
      new Error("Late operation failure")
    );

    await Promise.resolve();
    await Promise.resolve();
  }
);