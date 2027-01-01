// ============================================================
// API RETRY DECISION POLICY
// ============================================================
//
// Determines whether a failed request qualifies for an
// automatic retry.
//
// This module:
// - Accepts only standardized API errors.
// - Restricts automatic retries to GET requests.
// - Enforces the maximum retry count.
// - Respects Retry-After metadata.
// - Protects the original request deadline.
// - Suppresses retries for cancelled requests.
//
// This module does not execute HTTP requests or schedule timers.
// ============================================================

import {
  API_ERROR_CODES,
  isApiError,
} from "./apiErrors.js";

import {
  API_RETRY_CONFIG,
  isRetryableMethod,
  isRetryableHttpStatus,
  requiresRetryAfter,
  isValidRetryDelay,
  isPermittedRetryDelay,
  hasRetryAttemptsRemaining,
  hasSufficientRetryBudget,
} from "./apiRetryConfig.js";

// ============================================================
// RETRY DECISION REASONS
// ============================================================

export const RETRY_DECISION_REASONS = Object.freeze({
  ALLOWED: "ALLOWED",

  CANCELLED: "CANCELLED",

  METHOD_NOT_RETRYABLE: "METHOD_NOT_RETRYABLE",

  INVALID_ERROR: "INVALID_ERROR",

  ERROR_NOT_RETRYABLE: "ERROR_NOT_RETRYABLE",

  RETRY_LIMIT_REACHED: "RETRY_LIMIT_REACHED",

  RETRY_AFTER_REQUIRED: "RETRY_AFTER_REQUIRED",

  INVALID_RETRY_AFTER: "INVALID_RETRY_AFTER",

  DELAY_LIMIT_EXCEEDED: "DELAY_LIMIT_EXCEEDED",

  INSUFFICIENT_DEADLINE: "INSUFFICIENT_DEADLINE",
});

// ============================================================
// DECISION RESULT FACTORIES
// ============================================================

function denyRetry(reason) {
  return {
    allowed: false,
    delayMs: null,
    reason,
  };
}

function allowRetry(delayMs) {
  return {
    allowed: true,
    delayMs,
    reason: RETRY_DECISION_REASONS.ALLOWED,
  };
}

// ============================================================
// ERROR ELIGIBILITY
// ============================================================

export function isRetryableApiFailure(error) {
  if (!isApiError(error)) {
    return false;
  }

  if (!isRetryableMethod(error.method)) {
    return false;
  }

  if (
    error.retryable !== true ||
    error.outcomeUnknown === true
  ) {
    return false;
  }

  // Network failures do not have an HTTP response status.

  if (error.code === API_ERROR_CODES.NETWORK_ERROR) {
    return error.status === null;
  }

  // Local deadline expiry has no HTTP status.
  // HTTP 408 is distinct and may qualify for a retry.

  return isRetryableHttpStatus(error.status);
}

// ============================================================
// RETRY DECISION
// ============================================================

export function getRetryDecision({
  error,
  method,
  retryCount = 0,
  remainingMs,
  signal,
} = {}) {
  const reasons = RETRY_DECISION_REASONS;

  // ----------------------------------------------------------
  // 1. Cancellation protection
  // ----------------------------------------------------------

  if (signal?.aborted) {
    return denyRetry(reasons.CANCELLED);
  }

  // ----------------------------------------------------------
  // 2. HTTP method restriction
  // ----------------------------------------------------------

  if (!isRetryableMethod(method)) {
    return denyRetry(
      reasons.METHOD_NOT_RETRYABLE
    );
  }

  // ----------------------------------------------------------
  // 3. Standardized error validation
  // ----------------------------------------------------------

  if (!isApiError(error)) {
    return denyRetry(reasons.INVALID_ERROR);
  }

  // ----------------------------------------------------------
  // 4. Failure eligibility
  // ----------------------------------------------------------

  if (!isRetryableApiFailure(error)) {
    return denyRetry(
      reasons.ERROR_NOT_RETRYABLE
    );
  }

  // ----------------------------------------------------------
  // 5. Maximum retry count
  // ----------------------------------------------------------

  if (!hasRetryAttemptsRemaining(retryCount)) {
    return denyRetry(
      reasons.RETRY_LIMIT_REACHED
    );
  }

  // ----------------------------------------------------------
  // 6. Retry-After validation
  // ----------------------------------------------------------

  const retryAfterMs = error.retryAfterMs;

  const hasRetryAfter =
    retryAfterMs !== null &&
    retryAfterMs !== undefined;

  if (
    requiresRetryAfter(error.status) &&
    !hasRetryAfter
  ) {
    return denyRetry(
      reasons.RETRY_AFTER_REQUIRED
    );
  }

  if (
    hasRetryAfter &&
    !isValidRetryDelay(retryAfterMs)
  ) {
    return denyRetry(
      reasons.INVALID_RETRY_AFTER
    );
  }

  // ----------------------------------------------------------
  // 7. Calculate backoff
  // ----------------------------------------------------------

  const delayMs = hasRetryAfter
    ? Math.max(
        API_RETRY_CONFIG.BASE_DELAY_MS,
        retryAfterMs
      )
    : API_RETRY_CONFIG.BASE_DELAY_MS;

  // Never truncate a server-requested delay.

  if (!isPermittedRetryDelay(delayMs)) {
    return denyRetry(
      reasons.DELAY_LIMIT_EXCEEDED
    );
  }

  // ----------------------------------------------------------
  // 8. Overall deadline budget
  // ----------------------------------------------------------

  if (
    !hasSufficientRetryBudget(
      remainingMs,
      delayMs
    )
  ) {
    return denyRetry(
      reasons.INSUFFICIENT_DEADLINE
    );
  }

  // ----------------------------------------------------------
  // 9. Retry permitted
  // ----------------------------------------------------------

  return allowRetry(delayMs);
}