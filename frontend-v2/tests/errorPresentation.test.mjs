import test from "node:test";
import assert from "node:assert/strict";

import {
  API_ERROR_CODES,
  ApiError,
  createHttpError,
  createNetworkError,
  createTimeoutError,
  createInvalidResponseError,
} from "../src/apiErrors.js";

import {
  ERROR_SEVERITIES,
  PRESENTATION_CODES,
  isCancelledError,
  presentError,
  presentMutationFailure,
  presentRefreshFailure,
  formatErrorMessage,
} from "../src/errorPresentation.js";

// ============================================================
// CATEGORY 1 - CONSTANTS AND CONTRACTS
// 4 TESTS
// ============================================================

test("severity constants are immutable", () => {
  assert.equal(Object.isFrozen(ERROR_SEVERITIES), true);

  assert.deepEqual(ERROR_SEVERITIES, {
    ERROR: "error",
    WARNING: "warning",
    NONE: "none",
  });
});

test("presentation codes include every API error code", () => {
  for (const [key, value] of Object.entries(API_ERROR_CODES)) {
    assert.equal(PRESENTATION_CODES[key], value);
  }

  assert.equal(Object.isFrozen(PRESENTATION_CODES), true);
});

test("presentation objects expose the expected contract", () => {
  const result = presentError(new Error("Unexpected failure"));

  assert.deepEqual(
    Object.keys(result).sort(),
    [
      "code",
      "severity",
      "title",
      "message",
      "guidance",
      "outcomeUnknown",
      "silent",
    ].sort()
  );
});

test("presentation objects are immutable", () => {
  const result = presentError(new Error("Unexpected failure"));

  assert.equal(Object.isFrozen(result), true);
});

// ============================================================
// CATEGORY 2 - STRUCTURED API ERROR CLASSIFICATION
// 14 TESTS
// ============================================================

const classificationCases = [
  ["NETWORK_ERROR", "error", "Connection unavailable"],
  ["TIMEOUT_ERROR", "error", "Request timed out"],
  ["VALIDATION_ERROR", "error", "Invalid input"],
  ["AUTHENTICATION_ERROR", "error", "Authentication required"],
  ["AUTHORIZATION_ERROR", "error", "Access denied"],
  ["NOT_FOUND", "error", "Resource not found"],
  ["CONFLICT_ERROR", "warning", "Resource conflict"],
  ["PAYLOAD_TOO_LARGE", "error", "File too large"],
  ["UNSUPPORTED_MEDIA_TYPE", "error", "Unsupported content type"],
  ["RATE_LIMIT_ERROR", "warning", "Request limit reached"],
  ["SERVER_ERROR", "error", "Server unavailable"],
  ["INVALID_RESPONSE", "error", "Unexpected server response"],
  ["HTTP_ERROR", "error", "Request rejected"],
  ["UNKNOWN_ERROR", "error", "Unexpected error"],
];

for (const [code, severity, title] of classificationCases) {
  test(`classifies ${code} correctly`, () => {
    const error = new ApiError({
      code,
      method: "GET",
      endpoint: "/health",
      outcomeUnknown: false,
    });

    const result = presentError(error);

    assert.equal(result.code, code);
    assert.equal(result.severity, severity);
    assert.equal(result.title, title);
    assert.equal(result.silent, false);
    assert.equal(result.outcomeUnknown, false);
    assert.ok(result.message.length > 0);
    assert.ok(result.guidance.length > 0);
  });
}

// ============================================================
// CATEGORY 3 - SENSITIVE ERROR SANITIZATION
// 5 TESTS
// ============================================================

test("unknown exception does not expose sensitive text", () => {
  const secret = "database-password-SECRET-123";

  const result = presentError(new Error(secret));

  assert.equal(result.code, "UNKNOWN_ERROR");
  assert.equal(JSON.stringify(result).includes(secret), false);
});

test("modified API error message is not propagated", () => {
  const error = createNetworkError({
    method: "GET",
    endpoint: "/health",
  });

  error.message = "PRIVATE_DATABASE_CREDENTIAL";

  const result = presentError(error);

  assert.equal(result.code, "NETWORK_ERROR");

  assert.equal(
    JSON.stringify(result).includes("PRIVATE_DATABASE_CREDENTIAL"),
    false
  );
});

test("internal filesystem paths are not propagated", () => {
  const privatePath = "C:\\private\\backend\\secrets.env";

  const result = presentError(new Error(privatePath));

  assert.equal(result.code, "UNKNOWN_ERROR");
  assert.equal(result.message.includes(privatePath), false);
});

test("plain objects cannot impersonate structured API errors", () => {
  const result = presentError({
    code: "NETWORK_ERROR",
    message: "SENSITIVE_INTERNAL_MESSAGE",
    outcomeUnknown: true,
  });

  assert.equal(result.code, "UNKNOWN_ERROR");
  assert.equal(result.outcomeUnknown, false);

  assert.equal(
    JSON.stringify(result).includes("SENSITIVE_INTERNAL_MESSAGE"),
    false
  );
});

test("null and undefined errors receive safe fallback messages", () => {
  for (const error of [null, undefined]) {
    const result = presentError(error);

    assert.equal(result.code, "UNKNOWN_ERROR");
    assert.equal(result.silent, false);
    assert.ok(result.message.length > 0);
  }
});

// ============================================================
// CATEGORY 4 - TRUSTED LOCAL VALIDATION
// 6 TESTS
// ============================================================

const localValidationMessages = [
  "Please select a log file first.",
  "Unsupported file type. Upload a .log, .txt, .csv, or .json file.",
  "The selected file is empty.",
  "Please select a CSV file.",
  "Only CSV files are allowed for ML detection.",
  "The selected CSV file is empty.",
];

for (const message of localValidationMessages) {
  test(`preserves trusted validation: ${message}`, () => {
    const error = new Error(message);

    const result = presentError(error);

    assert.equal(result.code, "VALIDATION_ERROR");
    assert.equal(result.message, message);
    assert.equal(result.severity, "error");
    assert.equal(result.outcomeUnknown, false);

    const mutationResult = presentMutationFailure(error, {
      requestStarted: false,
    });

    assert.equal(mutationResult.code, "VALIDATION_ERROR");
    assert.equal(mutationResult.outcomeUnknown, false);
  });
}

// ============================================================
// CATEGORY 5 - CANCELLATION HANDLING
// 5 TESTS
// ============================================================

test("recognizes native AbortError", () => {
  const error = new DOMException("Cancelled", "AbortError");

  assert.equal(isCancelledError(error), true);
});

test("recognizes cancellation with a custom abort reason", () => {
  const controller = new AbortController();
  const reason = new Error("Custom cancellation reason");

  controller.abort(reason);

  assert.equal(
    isCancelledError(reason, {
      signal: controller.signal,
    }),
    true
  );
});

test("ordinary errors are not cancellation errors", () => {
  const controller = new AbortController();

  assert.equal(
    isCancelledError(new Error("Network failure"), {
      signal: controller.signal,
    }),
    false
  );
});

test("cancelled reads produce silent presentations", () => {
  const result = presentError(
    new DOMException("Cancelled", "AbortError")
  );

  assert.equal(result.code, "CANCELLED");
  assert.equal(result.severity, "none");
  assert.equal(result.silent, true);
  assert.equal(result.outcomeUnknown, false);
  assert.equal(formatErrorMessage(result), "");
});

test("aborted signals suppress custom read errors", () => {
  const controller = new AbortController();

  controller.abort("Custom abort reason");

  const result = presentError(controller.signal.reason, {
    signal: controller.signal,
  });

  assert.equal(result.silent, true);
  assert.equal(result.code, "CANCELLED");
});

// ============================================================
// CATEGORY 6 - MUTATION OUTCOME PROTECTION
// 8 TESTS
// ============================================================

function assertUncertainMutation(result) {
  assert.equal(result.code, "UNCERTAIN_MUTATION");
  assert.equal(result.severity, "warning");
  assert.equal(result.outcomeUnknown, true);
  assert.equal(result.silent, false);
  assert.match(result.guidance, /verify/i);
}

test("network failure during POST is treated as uncertain", () => {
  const error = createNetworkError({
    method: "POST",
    endpoint: "/logs/analyze",
  });

  assertUncertainMutation(presentMutationFailure(error));
});

test("timeout during PATCH is treated as uncertain", () => {
  const error = createTimeoutError({
    method: "PATCH",
    endpoint: "/incidents/1/status",
  });

  assertUncertainMutation(presentMutationFailure(error));
});

test("server failure during POST is treated as uncertain", () => {
  const error = createHttpError({
    status: 503,
    method: "POST",
    endpoint: "/ml-detection/analyze",
  });

  assertUncertainMutation(presentMutationFailure(error));
});

test("invalid mutation response is treated as uncertain", () => {
  const error = createInvalidResponseError({
    method: "PATCH",
    endpoint: "/incidents/1/status",
    status: 200,
  });

  assertUncertainMutation(presentMutationFailure(error));
});

test("cancelled submitted mutation is treated as uncertain", () => {
  const error = new DOMException("Cancelled", "AbortError");

  const result = presentMutationFailure(error, {
    requestStarted: true,
  });

  assertUncertainMutation(result);
});

test("mutation cancelled before submission is silent", () => {
  const error = new DOMException("Cancelled", "AbortError");

  const result = presentMutationFailure(error, {
    requestStarted: false,
  });

  assert.equal(result.code, "CANCELLED");
  assert.equal(result.silent, true);
  assert.equal(result.outcomeUnknown, false);
});

test("unknown failure after submission is treated as uncertain", () => {
  const result = presentMutationFailure(
    new Error("Unclassified failure"),
    { requestStarted: true }
  );

  assertUncertainMutation(result);
});

test("confirmed validation rejection is not treated as uncertain", () => {
  const error = createHttpError({
    status: 422,
    method: "POST",
    endpoint: "/logs/analyze",
  });

  const result = presentMutationFailure(error);

  assert.equal(result.code, "VALIDATION_ERROR");
  assert.equal(result.outcomeUnknown, false);
  assert.equal(result.silent, false);
});

// ============================================================
// CATEGORY 7 - RESOURCE REFRESH HANDLING
// 8 TESTS
// ============================================================

test("fully successful refresh produces no notification", () => {
  const result = presentRefreshFailure({
    successful: ["health", "alerts", "alertStats"],
  });

  assert.equal(result.silent, true);
  assert.equal(formatErrorMessage(result), "");
});

test("partial refresh produces a warning", () => {
  const result = presentRefreshFailure({
    successful: ["health"],
    failed: ["alerts"],
  });

  assert.equal(result.code, "PARTIAL_REFRESH");
  assert.equal(result.severity, "warning");
  assert.equal(result.outcomeUnknown, false);
});

test("complete refresh failure produces an error", () => {
  const result = presentRefreshFailure({
    failed: ["health", "alerts"],
  });

  assert.equal(result.code, "REFRESH_FAILED");
  assert.equal(result.severity, "error");
  assert.equal(result.silent, false);
});

test("successful mutation followed by refresh failure produces a warning", () => {
  const result = presentRefreshFailure({
    operationSucceeded: true,
    failed: ["alertStats"],
  });

  assert.equal(result.code, "REFRESH_FAILED");
  assert.equal(result.severity, "warning");
  assert.match(result.message, /operation succeeded/i);
  assert.match(result.guidance, /without repeating/i);
});

test("cancelled ordinary refresh is silent", () => {
  const result = presentRefreshFailure({
    cancelled: ["health", "alerts"],
  });

  assert.equal(result.silent, true);
});

test("cancelled refresh after successful mutation produces a warning", () => {
  const result = presentRefreshFailure({
    operationSucceeded: true,
    cancelled: ["alerts"],
  });

  assert.equal(result.severity, "warning");
  assert.equal(result.silent, false);
  assert.match(result.message, /operation succeeded/i);
});

test("refresh summaries do not expose raw failure messages", () => {
  const result = presentRefreshFailure({
    successful: ["health"],
    failed: [
      {
        resource: "alerts",
        message: "PRIVATE_DATABASE_SECRET",
      },
    ],
  });

  assert.equal(result.code, "PARTIAL_REFRESH");

  assert.equal(
    JSON.stringify(result).includes("PRIVATE_DATABASE_SECRET"),
    false
  );
});

test("invalid refresh collections are handled safely", () => {
  const result = presentRefreshFailure({
    successful: null,
    failed: "Invalid collection",
    cancelled: 42,
  });

  assert.equal(result.silent, true);
});

// ============================================================
// CATEGORY 8 - STRING MESSAGE FORMATTING
// 5 TESTS
// ============================================================

test("formatting combines message and recovery guidance", () => {
  const result = presentError(new Error("Unknown failure"));

  assert.equal(
    formatErrorMessage(result),
    `${result.message} ${result.guidance}`
  );
});

test("formatting suppresses silent presentations", () => {
  const result = presentError(
    new DOMException("Cancelled", "AbortError")
  );

  assert.equal(formatErrorMessage(result), "");
});

test("formatting handles missing presentation objects", () => {
  assert.equal(formatErrorMessage(null), "");
  assert.equal(formatErrorMessage(undefined), "");
});

test("formatting excludes empty and non-string fields", () => {
  assert.equal(
    formatErrorMessage({
      message: "A safe message.",
      guidance: null,
    }),
    "A safe message."
  );

  assert.equal(
    formatErrorMessage({
      message: "",
      guidance: "Refresh the data.",
    }),
    "Refresh the data."
  );
});

test("uncertain mutation formatting preserves verification guidance", () => {
  const result = presentMutationFailure(
    new Error("Unknown mutation failure")
  );

  const message = formatErrorMessage(result);

  assert.match(message, /may have completed/i);
  assert.match(message, /verify the current state/i);
  assert.doesNotMatch(message, /Unknown mutation failure/);
});
