import "./legacyAuthFixture.mjs";

import test from "node:test";
import assert from "node:assert/strict";

import { api } from "../src/api.js";

import {
  API_RETRY_CONFIG,
  isRetryableMethod,
  isRetryableHttpStatus,
  requiresRetryAfter,
  hasRetryAttemptsRemaining,
  isPermittedRetryDelay,
  hasSufficientRetryBudget,
} from "../src/apiRetryConfig.js";

import {
  API_ERROR_CODES,
  createHttpError,
  createNetworkError,
  createTimeoutError,
  createInvalidResponseError,
  parseRetryAfter,
} from "../src/apiErrors.js";

import {
  getRetryDecision,
  RETRY_DECISION_REASONS,
} from "../src/apiRetryPolicy.js";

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

function retryDecision(
  error,
  {
    method = "GET",
    retryCount = 0,
    remainingMs = 15000,
    signal,
  } = {}
) {
  return getRetryDecision({
    error,
    method,
    retryCount,
    remainingMs,
    signal,
  });
}

function httpError(
  status,
  retryAfter = null,
  method = "GET"
) {
  return createHttpError({
    status,
    method,
    endpoint: "/health",
    retryAfter,
  });
}

// ========================================
// CATEGORY 1 - RETRY CONFIGURATION
// ========================================

test("Retry configuration is immutable", () => {
  assert.equal(
    Object.isFrozen(API_RETRY_CONFIG),
    true
  );
});

test("Retry configuration uses approved values", () => {
  assert.equal(
    API_RETRY_CONFIG.MAX_RETRIES,
    1
  );

  assert.equal(
    API_RETRY_CONFIG.BASE_DELAY_MS,
    500
  );

  assert.equal(
    API_RETRY_CONFIG.MAX_DELAY_MS,
    5000
  );

  assert.equal(
    API_RETRY_CONFIG.MIN_REMAINING_ATTEMPT_MS,
    1000
  );
});

test("Only GET is eligible for automatic retry", () => {
  assert.equal(
    isRetryableMethod("GET"),
    true
  );

  assert.equal(
    isRetryableMethod("get"),
    true
  );

  for (const method of [
    "POST",
    "PATCH",
    "PUT",
    "DELETE",
    "HEAD",
    "OPTIONS",
  ]) {
    assert.equal(
      isRetryableMethod(method),
      false
    );
  }
});

test("Only approved HTTP statuses are retryable", () => {
  for (const status of [
    408,
    429,
    502,
    503,
    504,
  ]) {
    assert.equal(
      isRetryableHttpStatus(status),
      true
    );
  }

  for (const status of [
    400,
    401,
    403,
    404,
    409,
    422,
    500,
    501,
  ]) {
    assert.equal(
      isRetryableHttpStatus(status),
      false
    );
  }
});

test("HTTP 429 requires Retry-After", () => {
  assert.equal(
    requiresRetryAfter(429),
    true
  );

  assert.equal(
    requiresRetryAfter(503),
    false
  );
});

test("Only one additional attempt is permitted", () => {
  assert.equal(
    hasRetryAttemptsRemaining(0),
    true
  );

  assert.equal(
    hasRetryAttemptsRemaining(1),
    false
  );

  assert.equal(
    hasRetryAttemptsRemaining(2),
    false
  );

  assert.equal(
    hasRetryAttemptsRemaining(-1),
    false
  );
});

test("Retry delay remains within configured limits", () => {
  assert.equal(
    isPermittedRetryDelay(0),
    true
  );

  assert.equal(
    isPermittedRetryDelay(500),
    true
  );

  assert.equal(
    isPermittedRetryDelay(5000),
    true
  );

  assert.equal(
    isPermittedRetryDelay(5001),
    false
  );

  assert.equal(
    isPermittedRetryDelay(-1),
    false
  );

  assert.equal(
    isPermittedRetryDelay(1.5),
    false
  );
});

test("Retry budget includes minimum final attempt time", () => {
  assert.equal(
    hasSufficientRetryBudget(1500, 500),
    true
  );

  assert.equal(
    hasSufficientRetryBudget(1499, 500),
    false
  );

  assert.equal(
    hasSufficientRetryBudget(6000, 5000),
    true
  );

  assert.equal(
    hasSufficientRetryBudget(5999, 5000),
    false
  );
});

// ========================================
// CATEGORY 2 - RETRY DECISION POLICY
// ========================================

test("GET network failure permits retry", () => {
  const error = createNetworkError({
    method: "GET",
    endpoint: "/health",
  });

  const decision = retryDecision(error);

  assert.equal(decision.allowed, true);
  assert.equal(decision.delayMs, 500);
});

for (const status of [
  408,
  502,
  503,
  504,
]) {
  test(
    `HTTP ${status} permits default backoff`,
    () => {
      const decision = retryDecision(
        httpError(status)
      );

      assert.equal(decision.allowed, true);
      assert.equal(decision.delayMs, 500);
    }
  );
}

test("HTTP 500 does not permit retry", () => {
  const decision = retryDecision(
    httpError(500)
  );

  assert.equal(decision.allowed, false);

  assert.equal(
    decision.reason,
    RETRY_DECISION_REASONS.ERROR_NOT_RETRYABLE
  );
});

test("Expired request deadline does not permit retry", () => {
  const error = createTimeoutError({
    method: "GET",
    endpoint: "/health",
  });

  assert.equal(
    retryDecision(error).allowed,
    false
  );
});

test("Invalid response does not permit retry", () => {
  const error = createInvalidResponseError({
    method: "GET",
    endpoint: "/health",
  });

  assert.equal(
    retryDecision(error).allowed,
    false
  );
});

test("Native exceptions do not bypass retry policy", () => {
  const decision = retryDecision(
    new Error("Unexpected error")
  );

  assert.equal(decision.allowed, false);

  assert.equal(
    decision.reason,
    RETRY_DECISION_REASONS.INVALID_ERROR
  );
});

test("Retry limit prevents a third attempt", () => {
  const decision = retryDecision(
    httpError(503),
    {
      retryCount: 1,
    }
  );

  assert.equal(decision.allowed, false);

  assert.equal(
    decision.reason,
    RETRY_DECISION_REASONS.RETRY_LIMIT_REACHED
  );
});

test("Cancelled requests cannot be retried", () => {
  const controller = new AbortController();

  controller.abort();

  const decision = retryDecision(
    httpError(503),
    {
      signal: controller.signal,
    }
  );

  assert.equal(decision.allowed, false);

  assert.equal(
    decision.reason,
    RETRY_DECISION_REASONS.CANCELLED
  );
});

test("Insufficient deadline suppresses retry", () => {
  const decision = retryDecision(
    httpError(503),
    {
      remainingMs: 1499,
    }
  );

  assert.equal(decision.allowed, false);

  assert.equal(
    decision.reason,
    RETRY_DECISION_REASONS.INSUFFICIENT_DEADLINE
  );
});

// ========================================
// CATEGORY 3 - RETRY-AFTER HANDLING
// ========================================

test("HTTP 429 without Retry-After cannot retry", () => {
  const decision = retryDecision(
    httpError(429)
  );

  assert.equal(decision.allowed, false);

  assert.equal(
    decision.reason,
    RETRY_DECISION_REASONS.RETRY_AFTER_REQUIRED
  );
});

test("HTTP 429 with zero delay uses minimum backoff", () => {
  const decision = retryDecision(
    httpError(429, "0")
  );

  assert.equal(decision.allowed, true);
  assert.equal(decision.delayMs, 500);
});

test("Valid server delay is respected", () => {
  const decision = retryDecision(
    httpError(503, "2")
  );

  assert.equal(decision.allowed, true);
  assert.equal(decision.delayMs, 2000);
});

test("Maximum permitted server delay is accepted", () => {
  const decision = retryDecision(
    httpError(503, "5")
  );

  assert.equal(decision.allowed, true);
  assert.equal(decision.delayMs, 5000);
});

test("Excessive server delay suppresses retry", () => {
  const decision = retryDecision(
    httpError(503, "60")
  );

  assert.equal(decision.allowed, false);

  assert.equal(
    decision.reason,
    RETRY_DECISION_REASONS.DELAY_LIMIT_EXCEEDED
  );
});

test("Server delay cannot exceed remaining deadline budget", () => {
  const decision = retryDecision(
    httpError(503, "5"),
    {
      remainingMs: 5999,
    }
  );

  assert.equal(decision.allowed, false);

  assert.equal(
    decision.reason,
    RETRY_DECISION_REASONS.INSUFFICIENT_DEADLINE
  );
});

const invalidHeaders = [
  "",
  " ",
  "-5",
  "+2",
  "1.5",
  "invalid-delay",
  "999999999999999999999999999",
  "Wed, 31 Feb 2027 12:00:00 GMT",
];

for (const status of [429, 503]) {
  for (const header of invalidHeaders) {
    test(
      `HTTP ${status} rejects invalid Retry-After ${JSON.stringify(header)}`,
      () => {
        const error = httpError(
          status,
          header
        );

        assert.equal(
          error.retryable,
          false
        );

        assert.equal(
          error.retryAfterMs,
          null
        );

        assert.equal(
          retryDecision(error).allowed,
          false
        );
      }
    );
  }
}

test("Strict parser accepts canonical HTTP date", () => {
  const now = Date.UTC(
    2026,
    11,
    25,
    12,
    0,
    0
  );

  assert.equal(
    parseRetryAfter(
      "Fri, 25 Dec 2026 12:00:03 GMT",
      now
    ),
    3000
  );
});

test("Strict parser rejects impossible calendar dates", () => {
  assert.equal(
    parseRetryAfter(
      "Wed, 31 Feb 2027 12:00:00 GMT"
    ),
    null
  );
});

test("Strict parser rejects incorrect weekdays", () => {
  assert.equal(
    parseRetryAfter(
      "Mon, 25 Dec 2026 12:00:03 GMT"
    ),
    null
  );
});

test("Past HTTP dates produce zero delay", () => {
  const now = Date.UTC(
    2026,
    11,
    25,
    12,
    0,
    0
  );

  assert.equal(
    parseRetryAfter(
      "Fri, 25 Dec 2026 11:59:59 GMT",
      now
    ),
    0
  );
});

// ========================================
// CATEGORY 4 - PRODUCTION RETRY EXECUTION
// ========================================

test(
  "Successful GET uses one physical attempt",
  async (t) => {
    const calls = mockFetch(t, () =>
      jsonResponse({
        status: "healthy",
      })
    );

    const result = await api.health();

    assert.equal(calls.length, 1);
    assert.equal(result.status, "healthy");
  }
);

test(
  "GET recovers from a transient network failure",
  async (t) => {
    const calls = mockFetch(
      t,
      (_url, _options, attempt) => {
        if (attempt === 1) {
          throw new TypeError(
            "Simulated network failure"
          );
        }

        return jsonResponse({
          recovered: true,
        });
      }
    );

    const result = await api.health();

    assert.equal(calls.length, 2);
    assert.equal(result.recovered, true);
  }
);

for (const status of [
  408,
  502,
  503,
  504,
]) {
  test(
    `Production GET recovers from HTTP ${status}`,
    async (t) => {
      const calls = mockFetch(
        t,
        (_url, _options, attempt) => {
          if (attempt === 1) {
            return jsonResponse(
              {},
              status
            );
          }

          return jsonResponse({
            recovered: true,
          });
        }
      );

      const result = await api.health();

      assert.equal(calls.length, 2);
      assert.equal(result.recovered, true);
    }
  );
}

test(
  "Persistent network failure stops after two attempts",
  async (t) => {
    const calls = mockFetch(t, () => {
      throw new TypeError(
        "Simulated network failure"
      );
    });

    await assert.rejects(
      api.health(),
      (error) =>
        error.code ===
        API_ERROR_CODES.NETWORK_ERROR
    );

    assert.equal(calls.length, 2);
  }
);

test(
  "Persistent HTTP 503 stops after two attempts",
  async (t) => {
    const calls = mockFetch(t, () =>
      jsonResponse({}, 503)
    );

    await assert.rejects(
      api.health(),
      (error) =>
        error.status === 503 &&
        error.code ===
          API_ERROR_CODES.SERVER_ERROR
    );

    assert.equal(calls.length, 2);
  }
);

for (const status of [
  400,
  401,
  403,
  404,
  409,
  422,
  500,
]) {
  test(
    `Production HTTP ${status} is never retried`,
    async (t) => {
      const calls = mockFetch(t, () =>
        jsonResponse({}, status)
      );

      await assert.rejects(
        api.health(),
        (error) => error.status === status
      );

      assert.equal(calls.length, 1);
    }
  );
}

test(
  "Production HTTP 429 without header is not retried",
  async (t) => {
    const calls = mockFetch(t, () =>
      jsonResponse({}, 429)
    );

    await assert.rejects(
      api.health(),
      (error) => error.status === 429
    );

    assert.equal(calls.length, 1);
  }
);

test(
  "Production HTTP 429 with valid header recovers",
  async (t) => {
    const calls = mockFetch(
      t,
      (_url, _options, attempt) => {
        if (attempt === 1) {
          return jsonResponse(
            {},
            429,
            {
              "Retry-After": "0",
            }
          );
        }

        return jsonResponse({
          recovered: true,
        });
      }
    );

    const result = await api.health();

    assert.equal(calls.length, 2);
    assert.equal(result.recovered, true);
  }
);

test(
  "Production excessive Retry-After prevents retry",
  async (t) => {
    const calls = mockFetch(t, () =>
      jsonResponse(
        {},
        503,
        {
          "Retry-After": "60",
        }
      )
    );

    await assert.rejects(
      api.health(),
      (error) => error.status === 503
    );

    assert.equal(calls.length, 1);
  }
);

for (const header of [
  "",
  "-5",
  "1.5",
  "invalid-delay",
  "999999999999999999999999999",
]) {
  test(
    `Production rejects malformed Retry-After ${JSON.stringify(header)}`,
    async (t) => {
      const calls = mockFetch(t, () =>
        jsonResponse(
          {},
          503,
          {
            "Retry-After": header,
          }
        )
      );

      await assert.rejects(
        api.health(),
        (error) => error.status === 503
      );

      assert.equal(calls.length, 1);
    }
  );
}

test(
  "Malformed JSON response is not retried",
  async (t) => {
    const calls = mockFetch(t, () =>
      new Response(
        "invalid-json",
        {
          status: 200,
          headers: {
            "Content-Type": "application/json",
          },
        }
      )
    );

    await assert.rejects(
      api.health(),
      (error) =>
        error.code ===
        API_ERROR_CODES.INVALID_RESPONSE
    );

    assert.equal(calls.length, 1);
  }
);

// ========================================
// CATEGORY 5 - MUTATION RETRY SAFETY
// ========================================

test(
  "POST network failure is never retried",
  async (t) => {
    const calls = mockFetch(t, () => {
      throw new TypeError(
        "Simulated mutation failure"
      );
    });

    await assert.rejects(
      api.acknowledgeAlert(1),
      (error) =>
        error.code ===
          API_ERROR_CODES.NETWORK_ERROR &&
        error.outcomeUnknown === true
    );

    assert.equal(calls.length, 1);
  }
);

test(
  "Alert resolution HTTP 503 is never retried",
  async (t) => {
    const calls = mockFetch(t, () =>
      jsonResponse({}, 503)
    );

    await assert.rejects(
      api.resolveAlert(1),
      (error) =>
        error.status === 503 &&
        error.outcomeUnknown === true
    );

    assert.equal(calls.length, 1);
  }
);

test(
  "Incident PATCH HTTP 503 is never retried",
  async (t) => {
    const calls = mockFetch(t, () =>
      jsonResponse({}, 503)
    );

    await assert.rejects(
      api.updateIncidentStatus(
        1,
        "RESOLVED"
      ),
      (error) =>
        error.status === 503 &&
        error.outcomeUnknown === true
    );

    assert.equal(calls.length, 1);
  }
);

test(
  "Log analysis failure is never retried",
  async (t) => {
    const calls = mockFetch(t, () =>
      jsonResponse({}, 503)
    );

    const file = new File(
      ["sample security log"],
      "sample.log",
      {
        type: "text/plain",
      }
    );

    await assert.rejects(
      api.analyzeLogFile(file),
      (error) =>
        error.status === 503 &&
        error.outcomeUnknown === true
    );

    assert.equal(calls.length, 1);
  }
);

test(
  "ML analysis failure is never retried",
  async (t) => {
    const calls = mockFetch(t, () =>
      jsonResponse({}, 503)
    );

    const file = new File(
      ["user,computer\nuser1,pc1"],
      "sample.csv",
      {
        type: "text/csv",
      }
    );

    await assert.rejects(
      api.analyzeMlFile(file),
      (error) =>
        error.status === 503 &&
        error.outcomeUnknown === true
    );

    assert.equal(calls.length, 1);
  }
);