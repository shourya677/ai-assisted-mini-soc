import "./legacyAuthFixture.mjs";

import test from "node:test";
import assert from "node:assert/strict";

import {
  API_ERROR_CODES,
  ApiError,
  isApiError,
  isMutationMethod,
  classifyHttpStatus,
  parseRetryAfter,
  createHttpError,
  createNetworkError,
  createTimeoutError,
  createInvalidResponseError,
  createValidationError,
  createUnknownError,
  getErrorMessage,
} from "../src/apiErrors.js";

// ============================================================
// 1. ERROR OBJECT AND IDENTIFICATION
// ============================================================

test("ApiError extends the native Error class", () => {
  const error = new ApiError();

  assert.ok(error instanceof Error);
  assert.ok(error instanceof ApiError);
  assert.equal(error.name, "ApiError");
});

test("ApiError preserves structured error metadata", () => {
  const error = new ApiError({
    code: API_ERROR_CODES.SERVER_ERROR,
    status: 503,
    method: "GET",
    endpoint: "/alerts/stats",
    retryable: true,
    retryAfterMs: 1000,
  });

  assert.equal(error.code, "SERVER_ERROR");
  assert.equal(error.status, 503);
  assert.equal(error.method, "GET");
  assert.equal(error.endpoint, "/alerts/stats");
  assert.equal(error.retryable, true);
  assert.equal(error.retryAfterMs, 1000);
  assert.equal(error.outcomeUnknown, false);
});

test("ApiError normalizes lowercase HTTP methods", () => {
  const error = new ApiError({
    method: "patch",
  });

  assert.equal(error.method, "PATCH");
});

test("ApiError normalizes unknown error codes", () => {
  const error = new ApiError({
    code: "UNRECOGNIZED_ERROR",
  });

  assert.equal(
    error.code,
    API_ERROR_CODES.UNKNOWN_ERROR
  );
});

test("ApiError rejects invalid HTTP status metadata", () => {
  for (const status of [
    -1,
    0,
    99,
    600,
    200.5,
    "500",
    NaN,
    undefined,
  ]) {
    const error = new ApiError({ status });

    assert.equal(error.status, null);
  }
});

test("isApiError identifies only standardized errors", () => {
  assert.equal(
    isApiError(new ApiError()),
    true
  );

  assert.equal(
    isApiError(new Error("Native error")),
    false
  );

  assert.equal(isApiError(null), false);
  assert.equal(isApiError(undefined), false);

  assert.equal(
    isApiError({ name: "ApiError" }),
    false
  );
});

// ============================================================
// 2. HTTP STATUS CLASSIFICATION
// ============================================================

const statusMappings = [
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

for (const [status, expectedCode] of statusMappings) {
  test(
    `HTTP ${status} maps to ${expectedCode}`,
    () => {
      assert.equal(
        classifyHttpStatus(status),
        expectedCode
      );

      const error = createHttpError({
        status,
        method: "GET",
        endpoint: "/health",
      });

      assert.ok(isApiError(error));
      assert.equal(error.status, status);
      assert.equal(error.code, expectedCode);
    }
  );
}

// ============================================================
// 3. RETRY ELIGIBILITY
// ============================================================

test("Eligible transient GET failures are retryable", () => {
  for (const status of [
    408,
    429,
    502,
    503,
    504,
  ]) {
    const error = createHttpError({
      status,
      method: "GET",
    });

    assert.equal(error.retryable, true);
  }
});

test("Permanent GET failures are not retryable", () => {
  for (const status of [
    400,
    401,
    403,
    404,
    409,
    413,
    415,
    422,
    500,
  ]) {
    const error = createHttpError({
      status,
      method: "GET",
    });

    assert.equal(error.retryable, false);
  }
});

test("POST and PATCH failures are never retryable", () => {
  for (const method of ["POST", "PATCH"]) {
    for (const status of [
      408,
      429,
      500,
      502,
      503,
      504,
    ]) {
      const error = createHttpError({
        status,
        method,
      });

      assert.equal(error.retryable, false);
    }
  }
});

test("ApiError prevents manually enabling mutation retries", () => {
  for (const method of [
    "POST",
    "PUT",
    "PATCH",
    "DELETE",
  ]) {
    const error = new ApiError({
      method,
      retryable: true,
    });

    assert.equal(error.retryable, false);
  }
});

test("Mutation server failures mark the outcome as unknown", () => {
  for (const status of [
    408,
    500,
    502,
    503,
    504,
  ]) {
    const error = createHttpError({
      status,
      method: "PATCH",
    });

    assert.equal(error.outcomeUnknown, true);

    assert.match(
      error.message,
      /operation could not be confirmed/i
    );
  }

  const validationError = createHttpError({
    status: 422,
    method: "POST",
  });

  assert.equal(
    validationError.outcomeUnknown,
    false
  );
});

// ============================================================
// 4. NETWORK AND TIMEOUT ERRORS
// ============================================================

test("GET network failures are classified correctly", () => {
  const error = createNetworkError({
    method: "GET",
    endpoint: "/health",
  });

  assert.equal(
    error.code,
    API_ERROR_CODES.NETWORK_ERROR
  );

  assert.equal(error.status, null);
  assert.equal(error.retryable, true);
  assert.equal(error.outcomeUnknown, false);
});

test("POST network failures have uncertain outcomes", () => {
  const error = createNetworkError({
    method: "POST",
    endpoint: "/logs/analyze",
  });

  assert.equal(error.retryable, false);
  assert.equal(error.outcomeUnknown, true);

  assert.match(
    error.message,
    /operation could not be confirmed/i
  );
});

test("PATCH network failures have uncertain outcomes", () => {
  const error = createNetworkError({
    method: "PATCH",
    endpoint: "/incidents/INC-001/status",
  });

  assert.equal(error.retryable, false);
  assert.equal(error.outcomeUnknown, true);
});

test("GET deadline expiry produces a timeout error", () => {
  const error = createTimeoutError({
    method: "GET",
    endpoint: "/alerts/stats",
  });

  assert.equal(
    error.code,
    API_ERROR_CODES.TIMEOUT_ERROR
  );

  assert.equal(error.retryable, false);
  assert.equal(error.outcomeUnknown, false);
});

test("Mutation timeout does not permit automatic retries", () => {
  const error = createTimeoutError({
    method: "POST",
    endpoint: "/logs/analyze",
  });

  assert.equal(error.retryable, false);
  assert.equal(error.outcomeUnknown, true);
});

test("Timeout and network errors remain distinguishable", () => {
  const networkError = createNetworkError();
  const timeoutError = createTimeoutError();

  assert.notEqual(
    networkError.code,
    timeoutError.code
  );

  assert.notEqual(
    networkError.message,
    timeoutError.message
  );
});

// ============================================================
// 5. INVALID RESPONSE AND VALIDATION ERRORS
// ============================================================

test("Malformed GET responses are not retryable", () => {
  const error = createInvalidResponseError({
    method: "GET",
    endpoint: "/health",
    status: 200,
  });

  assert.equal(
    error.code,
    API_ERROR_CODES.INVALID_RESPONSE
  );

  assert.equal(error.status, 200);
  assert.equal(error.retryable, false);
  assert.equal(error.outcomeUnknown, false);
});

test("Malformed mutation responses have uncertain outcomes", () => {
  const error = createInvalidResponseError({
    method: "POST",
    endpoint: "/ml-detection/analyze",
    status: 200,
  });

  assert.equal(error.retryable, false);
  assert.equal(error.outcomeUnknown, true);
});

test("Client validation errors represent rejected input", () => {
  const error = createValidationError({
    endpoint: "/logs/analyze",
  });

  assert.equal(
    error.code,
    API_ERROR_CODES.VALIDATION_ERROR
  );

  assert.equal(error.method, "POST");
  assert.equal(error.status, null);
  assert.equal(error.retryable, false);
  assert.equal(error.outcomeUnknown, false);
});

test("Unknown errors preserve explicit mutation uncertainty", () => {
  const error = createUnknownError({
    method: "PATCH",
    outcomeUnknown: true,
  });

  assert.equal(
    error.code,
    API_ERROR_CODES.UNKNOWN_ERROR
  );

  assert.equal(error.retryable, false);
  assert.equal(error.outcomeUnknown, true);
});

// ============================================================
// 6. RETRY-AFTER HEADER PARSING
// ============================================================

test("Retry-After integer seconds are converted to milliseconds", () => {
  assert.equal(
    parseRetryAfter("5"),
    5000
  );
});

test("Retry-After supports zero seconds", () => {
  assert.equal(
    parseRetryAfter("0"),
    0
  );
});

test("Retry-After trims surrounding whitespace", () => {
  assert.equal(
    parseRetryAfter("  12  "),
    12000
  );
});

test("Retry-After rejects missing values", () => {
  for (const value of [
    null,
    undefined,
    "",
    "   ",
    5,
  ]) {
    assert.equal(
      parseRetryAfter(value),
      null
    );
  }
});

test("Retry-After rejects negative delay values", () => {
  assert.equal(
    parseRetryAfter("-5"),
    null
  );
});

test("Retry-After rejects fractional seconds", () => {
  assert.equal(
    parseRetryAfter("1.5"),
    null
  );
});

test("Retry-After rejects malformed dates", () => {
  for (const value of [
    "not-a-date",
    "tomorrow",
    "2026-12-25",
    "5 seconds",
  ]) {
    assert.equal(
      parseRetryAfter(value),
      null
    );
  }
});

test("Retry-After rejects unsafe numeric values", () => {
  assert.equal(
    parseRetryAfter(
      "999999999999999999999999999999999"
    ),
    null
  );
});

test("Retry-After supports future HTTP dates", () => {
  const now = Date.UTC(
    2026,
    11,
    25,
    12,
    0,
    0
  );

  const future = new Date(
    now + 15000
  ).toUTCString();

  assert.equal(
    parseRetryAfter(future, now),
    15000
  );
});

test("Retry-After treats past HTTP dates as zero delay", () => {
  const now = Date.UTC(
    2026,
    11,
    25,
    12,
    0,
    0
  );

  const past = new Date(
    now - 10000
  ).toUTCString();

  assert.equal(
    parseRetryAfter(past, now),
    0
  );
});

// ============================================================
// 7. ERROR MESSAGE SANITIZATION
// ============================================================

test("ApiError removes query strings from endpoint metadata", () => {
  const error = new ApiError({
    endpoint:
      "/alerts?source_ip=192.168.1.10&status=OPEN",
  });

  assert.equal(
    error.endpoint,
    "/alerts"
  );

  assert.doesNotMatch(
    error.endpoint,
    /192\.168\.1\.10/
  );
});

test("getErrorMessage preserves standardized messages", () => {
  const error = createHttpError({
    status: 503,
  });

  assert.equal(
    getErrorMessage(error),
    error.message
  );
});

test("getErrorMessage does not expose native exception details", () => {
  const error = new Error(
    "Internal database error: password=secret"
  );

  const message = getErrorMessage(
    error,
    "Unable to load dashboard data."
  );

  assert.equal(
    message,
    "Unable to load dashboard data."
  );

  assert.doesNotMatch(
    message,
    /password|secret|database/
  );
});

test("getErrorMessage handles invalid fallback values safely", () => {
  for (const fallback of [
    null,
    undefined,
    "",
    "   ",
    123,
  ]) {
    const message = getErrorMessage(
      new Error("Private internal error"),
      fallback
    );

    assert.equal(
      message,
      "An unexpected error occurred."
    );
  }
});

// ============================================================
// 8. MUTATION METHOD CLASSIFICATION
// ============================================================

test("State-changing HTTP methods are identified correctly", () => {
  for (const method of [
    "POST",
    "PUT",
    "PATCH",
    "DELETE",
    "post",
    "patch",
  ]) {
    assert.equal(
      isMutationMethod(method),
      true
    );
  }
});

test("Read-only HTTP methods are not classified as mutations", () => {
  for (const method of [
    "GET",
    "HEAD",
    "OPTIONS",
    "get",
    undefined,
  ]) {
    assert.equal(
      isMutationMethod(method),
      false
    );
  }
});