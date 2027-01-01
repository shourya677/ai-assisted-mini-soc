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

// ============================================================
// TEST HELPERS
// ============================================================

function mockFetch(t, handler) {
  const originalFetch = globalThis.fetch;
  const calls = [];

  globalThis.fetch = async (url, options = {}) => {
    calls.push({
      url: String(url),
      method: options.method || "GET",
      options,
    });

    return handler(url, options);
  };

  t.after(() => {
    globalThis.fetch = originalFetch;
  });

  return calls;
}

function jsonResponse(data, status = 200, headers = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json",
      ...headers,
    },
  });
}

function createLogFile() {
  return new File(
    ["LOGIN_FAILED user=admin ip=192.168.1.10"],
    "sample.log",
    {
      type: "text/plain",
    }
  );
}

function createMlFile() {
  return new File(
    ["timestamp,user,computer\n2026-12-25,admin,PC01"],
    "sample.csv",
    {
      type: "text/csv",
    }
  );
}

function assertApiError(error, expected) {
  assert.ok(error instanceof ApiError);
  assert.equal(error.name, "ApiError");

  for (const [key, value] of Object.entries(expected)) {
    assert.equal(error[key], value);
  }

  return true;
}

// ============================================================
// 1. HTTP ERROR CLASSIFICATION
// ============================================================

const httpCases = [
  [400, API_ERROR_CODES.VALIDATION_ERROR],
  [401, API_ERROR_CODES.AUTHENTICATION_ERROR],
  [403, API_ERROR_CODES.AUTHORIZATION_ERROR],
  [404, API_ERROR_CODES.NOT_FOUND],
  [408, API_ERROR_CODES.TIMEOUT_ERROR],
  [409, API_ERROR_CODES.CONFLICT_ERROR],
  [413, API_ERROR_CODES.PAYLOAD_TOO_LARGE],
  [415, API_ERROR_CODES.UNSUPPORTED_MEDIA_TYPE],
  [422, API_ERROR_CODES.VALIDATION_ERROR],
  [429, API_ERROR_CODES.RATE_LIMIT_ERROR],
  [500, API_ERROR_CODES.SERVER_ERROR],
  [502, API_ERROR_CODES.SERVER_ERROR],
  [503, API_ERROR_CODES.SERVER_ERROR],
  [504, API_ERROR_CODES.SERVER_ERROR],
  [418, API_ERROR_CODES.HTTP_ERROR],
];

const retryableStatuses = new Set([
  408,
  429,
  502,
  503,
  504,
]);

for (const [status, code] of httpCases) {
  test(`API integration classifies HTTP ${status}`, async (t) => {
    const calls = mockFetch(t, () =>
      jsonResponse(
        {
          detail: "Private backend error details",
        },
        status
      )
    );

    await assert.rejects(
      api.health(),
      (error) => {
        assertApiError(error, {
          code,
          status,
          method: "GET",
          endpoint: "/health",
          retryable: retryableStatuses.has(status),
          outcomeUnknown: false,
        });

        assert.doesNotMatch(
          error.message,
          /Private backend error details/
        );

        return true;
      }
    );

    // Retryable transient statuses receive one additional
    // attempt. HTTP 429 requires a valid Retry-After header.
    const expectedAttempts =
      retryableStatuses.has(status) && status !== 429
        ? 2
        : 1;

    assert.equal(calls.length, expectedAttempts);
  });
}

// ============================================================
// 2. SUCCESSFUL RESPONSE PARSING
// ============================================================

test("JSON API success preserves the complete response", async (t) => {
  const expected = {
    status: "healthy",
    service: "AI-Assisted Mini SOC",
  };

  const calls = mockFetch(t, () =>
    jsonResponse(expected)
  );

  const result = await api.health();

  assert.deepEqual(result, expected);
  assert.equal(calls.length, 1);
});

test("Log analysis preserves successful JSON responses", async (t) => {
  const expected = {
    alerts_found: 2,
    incidents_created: 1,
  };

  const calls = mockFetch(t, () =>
    jsonResponse(expected)
  );

  const result = await api.analyzeLogFile(
    createLogFile()
  );

  assert.deepEqual(result, expected);
  assert.equal(calls.length, 1);
  assert.equal(calls[0].method, "POST");
});

test("Log analysis preserves successful plain-text responses", async (t) => {
  mockFetch(t, () =>
    new Response("Analysis completed successfully.", {
      status: 200,
      headers: {
        "Content-Type": "text/plain",
      },
    })
  );

  const result = await api.analyzeLogFile(
    createLogFile()
  );

  assert.equal(
    result,
    "Analysis completed successfully."
  );
});

test("Automatic response parsing supports JSON suffix media types", async (t) => {
  const expected = {
    result: "success",
    alerts_found: 1,
  };

  mockFetch(t, () =>
    jsonResponse(expected, 200, {
      "Content-Type": "application/vnd.soc+json",
    })
  );

  const result = await api.analyzeLogFile(
    createLogFile()
  );

  assert.deepEqual(result, expected);
});

// ============================================================
// 3. INVALID RESPONSE HANDLING
// ============================================================

test("Malformed GET JSON produces INVALID_RESPONSE", async (t) => {
  mockFetch(t, () =>
    new Response('{"status":', {
      status: 200,
      headers: {
        "Content-Type": "application/json",
      },
    })
  );

  await assert.rejects(
    api.health(),
    (error) =>
      assertApiError(error, {
        code: "INVALID_RESPONSE",
        status: 200,
        method: "GET",
        retryable: false,
        outcomeUnknown: false,
      })
  );
});

test("Malformed log analysis JSON marks mutation outcome unknown", async (t) => {
  const calls = mockFetch(t, () =>
    new Response("{invalid-json}", {
      status: 200,
      headers: {
        "Content-Type": "application/json",
      },
    })
  );

  await assert.rejects(
    api.analyzeLogFile(createLogFile()),
    (error) =>
      assertApiError(error, {
        code: "INVALID_RESPONSE",
        status: 200,
        method: "POST",
        retryable: false,
        outcomeUnknown: true,
      })
  );

  assert.equal(calls.length, 1);
});

test("Missing HTTP response is classified as invalid", async (t) => {
  mockFetch(t, () => undefined);

  await assert.rejects(
    api.health(),
    (error) =>
      assertApiError(error, {
        code: "INVALID_RESPONSE",
        status: null,
        outcomeUnknown: false,
      })
  );
});

test("Malformed HTTP response metadata is rejected", async (t) => {
  mockFetch(t, () => ({
    ok: true,
    status: "200",
    json: async () => ({
      status: "healthy",
    }),
  }));

  await assert.rejects(
    api.health(),
    (error) =>
      assertApiError(error, {
        code: "INVALID_RESPONSE",
        retryable: false,
      })
  );
});

// ============================================================
// 4. NETWORK AND UNEXPECTED FAILURES
// ============================================================

test("GET transport failure produces NETWORK_ERROR", async (t) => {
  const calls = mockFetch(t, () => {
    throw new TypeError(
      "Private transport failure details"
    );
  });

  await assert.rejects(
    api.health(),
    (error) => {
      assertApiError(error, {
        code: "NETWORK_ERROR",
        method: "GET",
        retryable: true,
        outcomeUnknown: false,
      });

      assert.doesNotMatch(
        error.message,
        /Private transport failure details/
      );

      return true;
    }
  );

  assert.equal(calls.length, 2);
});

test("ML upload transport failure is never automatically retried", async (t) => {
  const calls = mockFetch(t, () => {
    throw new TypeError("Failed to fetch");
  });

  await assert.rejects(
    api.analyzeMlFile(createMlFile()),
    (error) =>
      assertApiError(error, {
        code: "NETWORK_ERROR",
        method: "POST",
        endpoint: "/ml-detection/analyze",
        retryable: false,
        outcomeUnknown: true,
      })
  );

  assert.equal(calls.length, 1);
});

test("Response body transport failure is classified as NETWORK_ERROR", async (t) => {
  mockFetch(t, () => ({
    ok: true,
    status: 200,

    json: async () => {
      throw new TypeError(
        "Connection interrupted while reading body"
      );
    },
  }));

  await assert.rejects(
    api.health(),
    (error) =>
      assertApiError(error, {
        code: "NETWORK_ERROR",
        retryable: true,
        outcomeUnknown: false,
      })
  );
});

test("Unexpected fetch exceptions do not expose internal details", async (t) => {
  mockFetch(t, () => {
    throw new Error(
      "Internal configuration: password=secret"
    );
  });

  await assert.rejects(
    api.health(),
    (error) => {
      assertApiError(error, {
        code: "UNKNOWN_ERROR",
        retryable: false,
        outcomeUnknown: false,
      });

      assert.doesNotMatch(
        error.message,
        /password|secret|configuration/
      );

      return true;
    }
  );
});

// ============================================================
// 5. CANCELLATION HANDLING
// ============================================================

test("Pre-cancelled request does not become an ApiError", async (t) => {
  const calls = mockFetch(t, () =>
    jsonResponse({
      status: "healthy",
    })
  );

  const controller = new AbortController();
  controller.abort();

  await assert.rejects(
    api.health({
      signal: controller.signal,
    }),
    (error) => {
      assert.equal(isAbortError(error), true);
      assert.equal(error instanceof ApiError, false);

      return true;
    }
  );

  assert.equal(calls.length, 0);
});

test("Native fetch cancellation remains an AbortError", async (t) => {
  mockFetch(t, () => {
    throw new DOMException(
      "Request cancelled",
      "AbortError"
    );
  });

  await assert.rejects(
    api.health(),
    (error) => {
      assert.equal(isAbortError(error), true);
      assert.equal(error instanceof ApiError, false);

      return true;
    }
  );
});

test("Response parsing cancellation remains separate from ApiError", async (t) => {
  mockFetch(t, () => ({
    ok: true,
    status: 200,

    json: async () => {
      throw new DOMException(
        "Response reading cancelled",
        "AbortError"
      );
    },
  }));

  await assert.rejects(
    api.health(),
    (error) => {
      assert.equal(isAbortError(error), true);
      assert.equal(error instanceof ApiError, false);

      return true;
    }
  );
});

// ============================================================
// 6. SANITIZATION AND RETRY METADATA
// ============================================================

test("HTTP error bodies are not parsed or exposed", async (t) => {
  let bodyReadCount = 0;

  mockFetch(t, () => ({
    ok: false,
    status: 500,

    headers: new Headers({
      "Content-Type": "application/json",
    }),

    json: async () => {
      bodyReadCount += 1;

      return {
        detail: "Sensitive database credentials",
      };
    },

    text: async () => {
      bodyReadCount += 1;

      return "Sensitive database credentials";
    },
  }));

  await assert.rejects(
    api.health(),
    (error) => {
      assertApiError(error, {
        code: "SERVER_ERROR",
        status: 500,
      });

      assert.doesNotMatch(
        error.message,
        /database|credentials/
      );

      return true;
    }
  );

  assert.equal(bodyReadCount, 0);
});

test("HTTP 429 preserves Retry-After metadata", async (t) => {
  const calls = mockFetch(t, () =>
    jsonResponse(
      {
        detail: "Rate limit exceeded",
      },
      429,
      {
        "Retry-After": "3",
      }
    )
  );

  await assert.rejects(
    api.health(),
    (error) =>
      assertApiError(error, {
        code: "RATE_LIMIT_ERROR",
        status: 429,
        retryable: true,
        retryAfterMs: 3000,
      })
  );

  assert.equal(calls.length, 2);
});

test("Filtered API errors do not expose query parameters", async (t) => {
  const calls = mockFetch(t, () =>
    jsonResponse(
      {
        detail: "Internal query failed",
      },
      500
    )
  );

  await assert.rejects(
    api.listAlerts({
      sourceIp: "192.168.1.10",
      severity: "HIGH",
    }),
    (error) => {
      assertApiError(error, {
        code: "SERVER_ERROR",
        endpoint: "/alerts",
      });

      assert.doesNotMatch(
        error.endpoint,
        /192\.168\.1\.10|severity|source_ip/
      );

      assert.doesNotMatch(
        error.message,
        /Internal query failed/
      );

      return true;
    }
  );

  assert.equal(calls.length, 1);

  assert.match(
    calls[0].url,
    /source_ip=192\.168\.1\.10/
  );
});

test("PATCH server failure preserves mutation uncertainty", async (t) => {
  const calls = mockFetch(t, () =>
    jsonResponse(
      {
        detail: "Private incident update error",
      },
      503,
      {
        "Retry-After": "2",
      }
    )
  );

  await assert.rejects(
    api.updateIncidentStatus(
      "INC-001",
      "RESOLVED"
    ),
    (error) => {
      assertApiError(error, {
        code: "SERVER_ERROR",
        status: 503,
        method: "PATCH",
        endpoint: "/incidents/INC-001/status",
        retryable: false,
        outcomeUnknown: true,
        retryAfterMs: 2000,
      });

      assert.match(
        error.message,
        /operation could not be confirmed/i
      );

      assert.doesNotMatch(
        error.message,
        /Private incident update error/
      );

      return true;
    }
  );

  assert.equal(calls.length, 1);
  assert.equal(calls[0].method, "PATCH");
});