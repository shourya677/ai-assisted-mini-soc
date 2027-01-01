// ============================================================
// API RETRY CONFIGURATION
// ============================================================
//
// Centralized policy for safe automatic retries.
//
// Design principles:
// - Retry only eligible GET requests.
// - Permit a maximum of one automatic retry.
// - Never retry state-changing operations.
// - Respect the original overall request deadline.
// - Never shorten a valid server-requested retry delay.
//
// This module defines policy only.
// It does not execute requests or schedule retries.
// ============================================================

export const API_RETRY_CONFIG = Object.freeze({
  MAX_RETRIES: 1,

  BASE_DELAY_MS: 500,

  MAX_DELAY_MS: 5000,

  MIN_REMAINING_ATTEMPT_MS: 1000,
});

// ============================================================
// RETRYABLE HTTP STATUS CODES
// ============================================================

export const RETRYABLE_HTTP_STATUSES = Object.freeze([
  408,
  429,
  502,
  503,
  504,
]);

// HTTP 429 requires valid Retry-After metadata.

export const RETRY_AFTER_REQUIRED_STATUSES =
  Object.freeze([
    429,
  ]);

// ============================================================
// INTERNAL LOOKUP SETS
// ============================================================

const retryableStatusSet = new Set(
  RETRYABLE_HTTP_STATUSES
);

const retryAfterRequiredStatusSet = new Set(
  RETRY_AFTER_REQUIRED_STATUSES
);

// ============================================================
// HTTP METHOD POLICY
// ============================================================

export function isRetryableMethod(method) {
  if (typeof method !== "string") {
    return false;
  }

  return method.trim().toUpperCase() === "GET";
}

// ============================================================
// HTTP STATUS POLICY
// ============================================================

export function isRetryableHttpStatus(status) {
  return (
    Number.isInteger(status) &&
    retryableStatusSet.has(status)
  );
}

export function requiresRetryAfter(status) {
  return (
    Number.isInteger(status) &&
    retryAfterRequiredStatusSet.has(status)
  );
}

// ============================================================
// RETRY COUNT VALIDATION
// ============================================================

export function isValidRetryCount(retryCount) {
  return (
    Number.isSafeInteger(retryCount) &&
    retryCount >= 0
  );
}

export function hasRetryAttemptsRemaining(
  retryCount
) {
  return (
    isValidRetryCount(retryCount) &&
    retryCount < API_RETRY_CONFIG.MAX_RETRIES
  );
}

// ============================================================
// DELAY VALIDATION
// ============================================================

export function isValidRetryDelay(delayMs) {
  return (
    Number.isSafeInteger(delayMs) &&
    delayMs >= 0
  );
}

export function isPermittedRetryDelay(delayMs) {
  return (
    isValidRetryDelay(delayMs) &&
    delayMs <= API_RETRY_CONFIG.MAX_DELAY_MS
  );
}

// ============================================================
// REMAINING DEADLINE BUDGET
// ============================================================

export function hasSufficientRetryBudget(
  remainingMs,
  delayMs
) {
  if (
    typeof remainingMs !== "number" ||
    !Number.isFinite(remainingMs) ||
    remainingMs < 0
  ) {
    return false;
  }

  if (!isPermittedRetryDelay(delayMs)) {
    return false;
  }

  const requiredBudget =
    delayMs +
    API_RETRY_CONFIG.MIN_REMAINING_ATTEMPT_MS;

  return remainingMs >= requiredBudget;
}