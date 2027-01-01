// ============================================================
// AI-ASSISTED MINI SOC
// Centralized API Configuration
// ============================================================

// A timeout value of zero disables the application-level
// request deadline.

export const API_TIMEOUTS = Object.freeze({
  GET_TIMEOUT_MS: 15000,

  MUTATION_TIMEOUT_MS: 30000,

  LOG_ANALYSIS_TIMEOUT_MS: 0,

  ML_ANALYSIS_TIMEOUT_MS: 0,
});

// ============================================================
// ENDPOINT-SPECIFIC TIMEOUT CONFIGURATION
// ============================================================

const ENDPOINT_TIMEOUTS = Object.freeze({
  "/logs/analyze":
    API_TIMEOUTS.LOG_ANALYSIS_TIMEOUT_MS,

  "/ml-detection/analyze":
    API_TIMEOUTS.ML_ANALYSIS_TIMEOUT_MS,
});

// ============================================================
// HTTP METHOD NORMALIZATION
// ============================================================

function normalizeMethod(method = "GET") {
  if (
    typeof method !== "string" ||
    !method.trim()
  ) {
    throw new TypeError(
      "HTTP method must be a non-empty string."
    );
  }

  return method.trim().toUpperCase();
}

// ============================================================
// ENDPOINT NORMALIZATION
// ============================================================

function normalizeEndpoint(endpoint) {
  if (
    typeof endpoint !== "string" ||
    !endpoint.trim()
  ) {
    throw new TypeError(
      "API endpoint must be a non-empty string."
    );
  }

  const path = endpoint
    .trim()
    .split(/[?#]/, 1)[0];

  if (
    !path.startsWith("/") ||
    path.startsWith("//")
  ) {
    throw new TypeError(
      "API endpoint must be a relative API path."
    );
  }

  return path.replace(/\/+$/, "") || "/";
}

// ============================================================
// REQUEST TIMEOUT RESOLUTION
// ============================================================

export function getRequestTimeout(
  endpoint,
  method = "GET"
) {
  const normalizedEndpoint =
    normalizeEndpoint(endpoint);

  const normalizedMethod =
    normalizeMethod(method);

  // Read-only requests use the standard GET deadline.
  if (
    normalizedMethod === "GET" ||
    normalizedMethod === "HEAD" ||
    normalizedMethod === "OPTIONS"
  ) {
    return API_TIMEOUTS.GET_TIMEOUT_MS;
  }

  // Long-running analysis operations have
  // endpoint-specific timeout configurations.
  if (
    normalizedMethod === "POST" &&
    Object.hasOwn(
      ENDPOINT_TIMEOUTS,
      normalizedEndpoint
    )
  ) {
    return ENDPOINT_TIMEOUTS[
      normalizedEndpoint
    ];
  }

  // All other state-changing requests use
  // the standard mutation deadline.
  return API_TIMEOUTS.MUTATION_TIMEOUT_MS;
}

// ============================================================
// TIMEOUT CONFIGURATION VALIDATION
// ============================================================

export function isValidTimeout(timeoutMs) {
  return (
    Number.isSafeInteger(timeoutMs) &&
    timeoutMs >= 0 &&
    timeoutMs <= 2147483647
  );
}

export function isTimeoutEnabled(timeoutMs) {
  if (!isValidTimeout(timeoutMs)) {
    throw new RangeError(
      "Invalid API timeout configuration."
    );
  }

  return timeoutMs > 0;
}