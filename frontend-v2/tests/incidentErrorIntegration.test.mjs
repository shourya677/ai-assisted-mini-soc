import test from "node:test";
import assert from "node:assert/strict";

import {
  ApiError,
  API_ERROR_CODES,
} from "../src/apiErrors.js";

import {
  presentMutationFailure,
  presentRefreshFailure,
  formatErrorMessage,
} from "../src/errorPresentation.js";

// ============================================================
// INCIDENT ERROR PRESENTATION TESTS
// ============================================================

const INTERNAL_DIAGNOSTIC =
  "Internal diagnostic information: private/incident-store.db";

// ============================================================
// VERIFIED ERROR FIXTURE
// ============================================================

function createIncidentError({
  code,
  status = null,
  outcomeUnknown = false,
}) {
  const error = new ApiError({
    code,
    status,
    method: "PATCH",
    endpoint: "/incidents/INC-001/status",
    retryable: false,
    outcomeUnknown,
  });

  // Verify the fixture before testing its presentation.
  assert.ok(error instanceof ApiError);
  assert.equal(error.code, code);
  assert.equal(error.status, status);
  assert.equal(error.method, "PATCH");
  assert.equal(error.retryable, false);
  assert.equal(error.outcomeUnknown, outcomeUnknown);

  // Simulate an error carrying unsafe diagnostic information.
  error.message = INTERNAL_DIAGNOSTIC;

  return error;
}

// ============================================================
// INC-E01: NETWORK FAILURE
// ============================================================

test(
  "INC-E01: Incident network failure produces uncertain warning",
  () => {
    const error = createIncidentError({
      code: API_ERROR_CODES.NETWORK_ERROR,
      outcomeUnknown: true,
    });

    const presentation = presentMutationFailure(
      error,
      { requestStarted: true }
    );

    assert.equal(presentation.severity, "warning");
    assert.equal(presentation.outcomeUnknown, true);
    assert.equal(presentation.silent, false);

    const message = formatErrorMessage(presentation);

    assert.match(
      message,
      /may have completed on the server/
    );

    assert.match(
      message,
      /Verify the current state/
    );

    assert.doesNotMatch(
      message,
      /Internal diagnostic information|incident-store/
    );
  }
);

// ============================================================
// INC-E02: UNEXPECTED INTERNAL ERROR
// ============================================================

test(
  "INC-E02: Unexpected incident error hides internal diagnostics",
  () => {
    const error = new Error(
      "Internal database path: private/incident-store.db"
    );

    const presentation = presentMutationFailure(
      error,
      { requestStarted: true }
    );

    const message = formatErrorMessage(presentation);

    assert.equal(presentation.severity, "warning");
    assert.equal(presentation.outcomeUnknown, true);
    assert.equal(presentation.silent, false);

    assert.doesNotMatch(
      message,
      /private|incident-store|database path/
    );

    assert.match(
      message,
      /Verify the current state/
    );
  }
);

// ============================================================
// INC-E03: CONFIRMED VALIDATION FAILURE
// ============================================================

test(
  "INC-E03: Confirmed incident validation failure remains an error",
  () => {
    const error = createIncidentError({
      code: API_ERROR_CODES.VALIDATION_ERROR,
      status: 422,
      outcomeUnknown: false,
    });

    const presentation = presentMutationFailure(
      error,
      { requestStarted: true }
    );

    assert.equal(
      presentation.code,
      API_ERROR_CODES.VALIDATION_ERROR
    );

    assert.equal(presentation.severity, "error");
    assert.equal(presentation.outcomeUnknown, false);
    assert.equal(presentation.silent, false);

    assert.doesNotMatch(
      formatErrorMessage(presentation),
      /Internal diagnostic information|incident-store/
    );
  }
);

// ============================================================
// INC-E04: HTTP CONFLICT
// ============================================================

test(
  "INC-E04: Incident conflict produces recoverable warning",
  () => {
    const error = createIncidentError({
      code: API_ERROR_CODES.CONFLICT_ERROR,
      status: 409,
      outcomeUnknown: false,
    });

    const presentation = presentMutationFailure(
      error,
      { requestStarted: true }
    );

    assert.equal(
      presentation.code,
      API_ERROR_CODES.CONFLICT_ERROR
    );

    assert.equal(presentation.severity, "warning");
    assert.equal(presentation.outcomeUnknown, false);
    assert.equal(presentation.silent, false);

    assert.doesNotMatch(
      formatErrorMessage(presentation),
      /Internal diagnostic information|incident-store/
    );
  }
);

// ============================================================
// INC-E05: SUCCESSFUL MUTATION, FAILED REFRESH
// ============================================================

test(
  "INC-E05: Confirmed incident update with failed refresh produces warning",
  () => {
    const presentation = presentRefreshFailure({
      successful: [],
      failed: ["incidents"],
      cancelled: [],
      operationSucceeded: true,
    });

    const message = formatErrorMessage(presentation);

    assert.equal(presentation.severity, "warning");
    assert.equal(presentation.silent, false);
    assert.equal(presentation.outcomeUnknown, false);

    assert.match(
      message,
      /The operation succeeded/
    );

    assert.match(
      message,
      /without repeating the completed operation/
    );
  }
);

// ============================================================
// INC-E06: SUCCESSFUL MUTATION, CANCELLED REFRESH
// ============================================================

test(
  "INC-E06: Confirmed incident update with cancelled refresh produces warning",
  () => {
    const presentation = presentRefreshFailure({
      successful: [],
      failed: [],
      cancelled: ["incidents"],
      operationSucceeded: true,
    });

    const message = formatErrorMessage(presentation);

    assert.equal(presentation.severity, "warning");
    assert.equal(presentation.silent, false);
    assert.equal(presentation.outcomeUnknown, false);

    assert.match(
      message,
      /The operation succeeded/
    );

    assert.match(
      message,
      /subsequent refresh did not complete/
    );

    assert.match(
      message,
      /Refresh the affected resources to verify their current state/
    );

    assert.doesNotMatch(
      message,
      /operation failed|repeat the operation/i
    );
  }
);