// ============================================================
// AI-ASSISTED MINI SOC
// CENTRALIZED API ERROR CLASSIFICATION
// ============================================================

export const API_ERROR_CODES = Object.freeze({
  NETWORK_ERROR: "NETWORK_ERROR",
  TIMEOUT_ERROR: "TIMEOUT_ERROR",
  VALIDATION_ERROR: "VALIDATION_ERROR",
  AUTHENTICATION_ERROR: "AUTHENTICATION_ERROR",
  AUTHORIZATION_ERROR: "AUTHORIZATION_ERROR",
  NOT_FOUND: "NOT_FOUND",
  CONFLICT_ERROR: "CONFLICT_ERROR",
  PAYLOAD_TOO_LARGE: "PAYLOAD_TOO_LARGE",
  UNSUPPORTED_MEDIA_TYPE: "UNSUPPORTED_MEDIA_TYPE",
  RATE_LIMIT_ERROR: "RATE_LIMIT_ERROR",
  SERVER_ERROR: "SERVER_ERROR",
  INVALID_RESPONSE: "INVALID_RESPONSE",
  HTTP_ERROR: "HTTP_ERROR",
  UNKNOWN_ERROR: "UNKNOWN_ERROR",
});

// ============================================================
// STANDARD USER-FACING ERROR MESSAGES
// ============================================================

const ERROR_MESSAGES = Object.freeze({
  NETWORK_ERROR:
    "Unable to connect to the SOC backend. Check your connection and try again.",

  TIMEOUT_ERROR:
    "The server is taking too long to respond. Please try again.",

  VALIDATION_ERROR:
    "The submitted input is invalid. Please check your input.",

  AUTHENTICATION_ERROR:
    "Authentication is required to access this resource.",

  AUTHORIZATION_ERROR:
    "You do not have permission to perform this operation.",

  NOT_FOUND:
    "The requested record could not be found.",

  CONFLICT_ERROR:
    "The operation conflicts with the current resource state. Refresh the data and try again.",

  PAYLOAD_TOO_LARGE:
    "The selected file exceeds the permitted upload size.",

  UNSUPPORTED_MEDIA_TYPE:
    "The submitted file or content type is not supported.",

  RATE_LIMIT_ERROR:
    "Too many requests. Please wait before trying again.",

  SERVER_ERROR:
    "The server could not complete your request. Please try again later.",

  INVALID_RESPONSE:
    "The server returned an unexpected response.",

  HTTP_ERROR:
    "The server rejected the request.",

  UNKNOWN_ERROR:
    "An unexpected error occurred.",
});

// ============================================================
// INTERNAL HELPERS
// ============================================================

const VALID_ERROR_CODES = new Set(
  Object.values(API_ERROR_CODES)
);

const READ_RETRY_STATUSES = new Set([
  408,
  429,
  502,
  503,
  504,
]);

const MUTATION_METHODS = new Set([
  "POST",
  "PUT",
  "PATCH",
  "DELETE",
]);

function normalizeMethod(method = "GET") {
  return String(method || "GET").toUpperCase();
}

function normalizeStatus(status) {
  if (
    Number.isInteger(status) &&
    status >= 100 &&
    status <= 599
  ) {
    return status;
  }

  return null;
}

function normalizeCode(code) {
  return VALID_ERROR_CODES.has(code)
    ? code
    : API_ERROR_CODES.UNKNOWN_ERROR;
}

function normalizeRetryAfter(retryAfterMs) {
  if (
    typeof retryAfterMs === "number" &&
    Number.isFinite(retryAfterMs) &&
    retryAfterMs >= 0
  ) {
    return retryAfterMs;
  }

  return null;
}

export function isMutationMethod(method) {
  return MUTATION_METHODS.has(
    normalizeMethod(method)
  );
}

// ============================================================
// STANDARDIZED API ERROR CLASS
// ============================================================

export class ApiError extends Error {
  constructor({
    code = API_ERROR_CODES.UNKNOWN_ERROR,
    status = null,
    method = "GET",
    endpoint = "",
    retryable = false,
    outcomeUnknown = false,
    retryAfterMs = null,
  } = {}) {
    const normalizedCode = normalizeCode(code);

    const normalizedMethod =
      normalizeMethod(method);

    const uncertainOutcome =
      isMutationMethod(normalizedMethod) &&
      Boolean(outcomeUnknown);

    const baseMessage =
      ERROR_MESSAGES[normalizedCode];

    const message = uncertainOutcome
      ? `${baseMessage} The operation could not be confirmed. Refresh the current state before trying again.`
      : baseMessage;

    super(message);

    this.name = "ApiError";

    this.code = normalizedCode;

    this.status = normalizeStatus(status);

    this.method = normalizedMethod;

    this.endpoint =
      typeof endpoint === "string"
        ? endpoint.split("?")[0]
        : "";

    this.retryable =
      normalizedMethod === "GET" &&
      Boolean(retryable);

    this.outcomeUnknown = uncertainOutcome;

    this.retryAfterMs =
      normalizeRetryAfter(retryAfterMs);
  }
}

// ============================================================
// ERROR IDENTIFICATION
// ============================================================

export function isApiError(error) {
  return error instanceof ApiError;
}

// ============================================================
// HTTP STATUS CLASSIFICATION
// ============================================================

export function classifyHttpStatus(status) {
  switch (status) {
    case 400:
    case 422:
      return API_ERROR_CODES.VALIDATION_ERROR;

    case 401:
      return API_ERROR_CODES.AUTHENTICATION_ERROR;

    case 403:
      return API_ERROR_CODES.AUTHORIZATION_ERROR;

    case 404:
      return API_ERROR_CODES.NOT_FOUND;

    case 408:
      return API_ERROR_CODES.TIMEOUT_ERROR;

    case 409:
      return API_ERROR_CODES.CONFLICT_ERROR;

    case 413:
      return API_ERROR_CODES.PAYLOAD_TOO_LARGE;

    case 415:
      return API_ERROR_CODES.UNSUPPORTED_MEDIA_TYPE;

    case 429:
      return API_ERROR_CODES.RATE_LIMIT_ERROR;

    default:
      if (status >= 500 && status <= 599) {
        return API_ERROR_CODES.SERVER_ERROR;
      }

      return API_ERROR_CODES.HTTP_ERROR;
  }
}

// ============================================================
// RETRY-AFTER HEADER PARSING
// ============================================================

export function parseRetryAfter(
  value,
  now = Date.now()
) {
  if (
    typeof value !== "string" ||
    !value.trim()
  ) {
    return null;
  }

  const normalizedValue = value.trim();

  // Retry-After expressed as integer seconds.
  if (/^\d+$/.test(normalizedValue)) {
    const milliseconds =
      Number(normalizedValue) * 1000;

    return Number.isSafeInteger(milliseconds)
      ? milliseconds
      : null;
  }

  // Reject negative, fractional and signed numbers.
  if (/^[+-]?\d+(\.\d+)?$/.test(normalizedValue)) {
    return null;
  }

  // Accept only the canonical IMF-fixdate format.
  const httpDatePattern =
    /^(Mon|Tue|Wed|Thu|Fri|Sat|Sun), \d{2} [A-Z][a-z]{2} \d{4} \d{2}:\d{2}:\d{2} GMT$/;

  if (!httpDatePattern.test(normalizedValue)) {
    return null;
  }

  const timestamp = Date.parse(normalizedValue);

  if (
    !Number.isFinite(timestamp) ||
    !Number.isFinite(now)
  ) {
    return null;
  }

  // Reject impossible dates, incorrect weekdays,
  // and values silently normalized by Date.parse().
  const canonicalDate =
    new Date(timestamp).toUTCString();

  if (canonicalDate !== normalizedValue) {
    return null;
  }

  const delayMs = Math.max(
    0,
    timestamp - now
  );

  return Number.isSafeInteger(delayMs)
    ? delayMs
    : null;
}

export function createHttpError({
  status,
  method = "GET",
  endpoint = "",
  retryAfter = null,
} = {}) {
  const normalizedMethod =
    normalizeMethod(method);

  const normalizedStatus =
    normalizeStatus(status);

  const code =
    classifyHttpStatus(normalizedStatus);

  const retryAfterMs =
    parseRetryAfter(retryAfter);

  const retryAfterProvided =
    retryAfter !== null &&
    retryAfter !== undefined;

  const invalidRetryAfter =
    retryAfterProvided &&
    retryAfterMs === null;

  // Missing optional headers permit default backoff.
  // Supplied but invalid headers suppress retries.
  const retryable =
    normalizedMethod === "GET" &&
    READ_RETRY_STATUSES.has(normalizedStatus) &&
    !invalidRetryAfter;

  const outcomeUnknown =
    isMutationMethod(normalizedMethod) &&
    (
      normalizedStatus === 408 ||
      normalizedStatus === null ||
      normalizedStatus >= 500
    );

  return new ApiError({
    code,
    status: normalizedStatus,
    method: normalizedMethod,
    endpoint,
    retryable,
    outcomeUnknown,
    retryAfterMs,
  });
}

export function createNetworkError({
  method = "GET",
  endpoint = "",
} = {}) {
  const normalizedMethod =
    normalizeMethod(method);

  return new ApiError({
    code: API_ERROR_CODES.NETWORK_ERROR,
    method: normalizedMethod,
    endpoint,

    retryable:
      normalizedMethod === "GET",

    outcomeUnknown:
      isMutationMethod(normalizedMethod),
  });
}

// ============================================================
// TIMEOUT ERROR FACTORY
// ============================================================

export function createTimeoutError({
  method = "GET",
  endpoint = "",
} = {}) {
  const normalizedMethod =
    normalizeMethod(method);

  return new ApiError({
    code: API_ERROR_CODES.TIMEOUT_ERROR,
    method: normalizedMethod,
    endpoint,

    // An expired overall request deadline
    // must not initiate another request.
    retryable: false,

    outcomeUnknown:
      isMutationMethod(normalizedMethod),
  });
}

// ============================================================
// INVALID RESPONSE ERROR FACTORY
// ============================================================

export function createInvalidResponseError({
  method = "GET",
  endpoint = "",
  status = null,
} = {}) {
  const normalizedMethod =
    normalizeMethod(method);

  return new ApiError({
    code: API_ERROR_CODES.INVALID_RESPONSE,
    status,
    method: normalizedMethod,
    endpoint,
    retryable: false,

    outcomeUnknown:
      isMutationMethod(normalizedMethod),
  });
}

// ============================================================
// CLIENT-SIDE VALIDATION ERROR FACTORY
// ============================================================

export function createValidationError({
  method = "POST",
  endpoint = "",
} = {}) {
  return new ApiError({
    code: API_ERROR_CODES.VALIDATION_ERROR,
    method,
    endpoint,
    retryable: false,
    outcomeUnknown: false,
  });
}

// ============================================================
// UNKNOWN ERROR FACTORY
// ============================================================

export function createUnknownError({
  method = "GET",
  endpoint = "",
  outcomeUnknown = false,
} = {}) {
  return new ApiError({
    code: API_ERROR_CODES.UNKNOWN_ERROR,
    method,
    endpoint,
    retryable: false,
    outcomeUnknown,
  });
}

// ============================================================
// SAFE USER-FACING MESSAGE
// ============================================================

export function getErrorMessage(
  error,
  fallback = ERROR_MESSAGES.UNKNOWN_ERROR
) {
  if (isApiError(error)) {
    return error.message;
  }

  // Do not display arbitrary native exception
  // messages or raw backend response bodies.
  return typeof fallback === "string" &&
    fallback.trim()
    ? fallback
    : ERROR_MESSAGES.UNKNOWN_ERROR;
}