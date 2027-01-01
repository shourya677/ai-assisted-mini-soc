// ============================================================
// AI-ASSISTED MINI SOC
// SHARED FRONTEND ERROR PRESENTATION
// ============================================================

import {
  API_ERROR_CODES,
  isApiError,
} from "./apiErrors.js";

// ============================================================
// PRESENTATION CONSTANTS
// ============================================================

export const ERROR_SEVERITIES = Object.freeze({
  ERROR: "error",
  WARNING: "warning",
  NONE: "none",
});

export const PRESENTATION_CODES = Object.freeze({
  ...API_ERROR_CODES,
  CANCELLED: "CANCELLED",
  UNCERTAIN_MUTATION: "UNCERTAIN_MUTATION",
  REFRESH_FAILED: "REFRESH_FAILED",
  PARTIAL_REFRESH: "PARTIAL_REFRESH",
});

// ============================================================
// TRUSTED PRESENTATION DEFINITIONS
// ============================================================

const DEFINITIONS = Object.freeze({
  NETWORK_ERROR: {
    title: "Connection unavailable",
    message: "Unable to connect to the SOC backend.",
    guidance: "Check your connection and refresh the data.",
  },

  TIMEOUT_ERROR: {
    title: "Request timed out",
    message: "The request exceeded its permitted response time.",
    guidance: "Refresh the data when the server is available.",
  },

  VALIDATION_ERROR: {
    title: "Invalid input",
    message: "The submitted input could not be accepted.",
    guidance: "Check the input before submitting it again.",
  },

  AUTHENTICATION_ERROR: {
    title: "Authentication required",
    message: "Authentication is required to access this resource.",
    guidance: "Verify your authentication status.",
  },

  AUTHORIZATION_ERROR: {
    title: "Access denied",
    message: "You do not have permission to perform this operation.",
    guidance: "Verify your access permissions.",
  },

  NOT_FOUND: {
    title: "Resource not found",
    message: "The requested record could not be found.",
    guidance: "Refresh the current records.",
  },

  CONFLICT_ERROR: {
    title: "Resource conflict",
    message: "The operation conflicts with the current resource state.",
    guidance: "Refresh the current state before proceeding.",
    severity: ERROR_SEVERITIES.WARNING,
  },

  PAYLOAD_TOO_LARGE: {
    title: "File too large",
    message: "The submitted content exceeds the permitted size.",
    guidance: "Select a smaller file or reduce the submitted content.",
  },

  UNSUPPORTED_MEDIA_TYPE: {
    title: "Unsupported content type",
    message: "The submitted file or content type is not supported.",
    guidance: "Select a supported file format.",
  },

  RATE_LIMIT_ERROR: {
    title: "Request limit reached",
    message: "The server is receiving too many requests.",
    guidance: "Wait before submitting another request.",
    severity: ERROR_SEVERITIES.WARNING,
  },

  SERVER_ERROR: {
    title: "Server unavailable",
    message: "The SOC backend could not complete the request.",
    guidance: "Check the backend status and refresh when available.",
  },

  INVALID_RESPONSE: {
    title: "Unexpected server response",
    message: "The server response could not be processed.",
    guidance: "Check the backend status and refresh the data.",
  },

  HTTP_ERROR: {
    title: "Request rejected",
    message: "The server rejected the request.",
    guidance: "Check the request and current resource state.",
  },

  UNKNOWN_ERROR: {
    title: "Unexpected error",
    message: "An unexpected error occurred.",
    guidance: "Check the current state before proceeding.",
  },
});

// ============================================================
// TRUSTED LOCAL VALIDATION MESSAGES
// ============================================================

const LOCAL_VALIDATION_MESSAGES = new Set([
  "Please select a log file first.",
  "Unsupported file type. Upload a .log, .txt, .csv, or .json file.",
  "The selected file is empty.",
  "Please select a CSV file.",
  "Only CSV files are allowed for ML detection.",
  "The selected CSV file is empty.",
]);

// ============================================================
// INTERNAL HELPERS
// ============================================================

function createPresentation({
  code = PRESENTATION_CODES.UNKNOWN_ERROR,
  severity = ERROR_SEVERITIES.ERROR,
  title = "",
  message = "",
  guidance = "",
  outcomeUnknown = false,
  silent = false,
} = {}) {
  return Object.freeze({
    code,
    severity,
    title,
    message,
    guidance,
    outcomeUnknown: Boolean(outcomeUnknown),
    silent: Boolean(silent),
  });
}

function createSilentPresentation() {
  return createPresentation({
    code: PRESENTATION_CODES.CANCELLED,
    severity: ERROR_SEVERITIES.NONE,
    silent: true,
  });
}

function createUncertainMutationPresentation() {
  return createPresentation({
    code: PRESENTATION_CODES.UNCERTAIN_MUTATION,
    severity: ERROR_SEVERITIES.WARNING,
    title: "Operation could not be confirmed",
    message:
      "The operation may have completed on the server.",
    guidance:
      "Verify the current state before submitting the operation again.",
    outcomeUnknown: true,
  });
}

// ============================================================
// CANCELLATION DETECTION
// ============================================================

export function isCancelledError(
  error,
  { signal } = {}
) {
  return (
    signal?.aborted === true ||
    error?.name === "AbortError"
  );
}

// ============================================================
// GENERAL ERROR PRESENTATION
// ============================================================

export function presentError(
  error,
  { signal } = {}
) {
  if (
    isApiError(error) &&
    error.outcomeUnknown === true
  ) {
    return createUncertainMutationPresentation();
  }

  if (isCancelledError(error, { signal })) {
    return createSilentPresentation();
  }

  if (isApiError(error)) {
    const code = Object.hasOwn(
      DEFINITIONS,
      error.code
    )
      ? error.code
      : PRESENTATION_CODES.UNKNOWN_ERROR;

    const definition = DEFINITIONS[code];

    return createPresentation({
      code,
      severity:
        definition.severity ??
        ERROR_SEVERITIES.ERROR,
      title: definition.title,
      message: definition.message,
      guidance: definition.guidance,
    });
  }

  // Preserve only explicitly trusted local validation
  // messages. Never display arbitrary exception text.
  if (
    error instanceof Error &&
    LOCAL_VALIDATION_MESSAGES.has(error.message)
  ) {
    return createPresentation({
      code: PRESENTATION_CODES.VALIDATION_ERROR,
      title: "Invalid input",
      message: error.message,
      guidance: "Correct the input before proceeding.",
    });
  }

  return createPresentation({
    code: PRESENTATION_CODES.UNKNOWN_ERROR,
    ...DEFINITIONS.UNKNOWN_ERROR,
  });
}

// ============================================================
// MUTATION FAILURE PRESENTATION
// ============================================================

export function presentMutationFailure(
  error,
  {
    signal,
    requestStarted = true,
  } = {}
) {
  if (
    isApiError(error) &&
    error.outcomeUnknown === true
  ) {
    return createUncertainMutationPresentation();
  }

  // A cancelled mutation that has already been
  // submitted may still complete on the server.
  if (isCancelledError(error, { signal })) {
    return requestStarted
      ? createUncertainMutationPresentation()
      : createSilentPresentation();
  }

  const presentation = presentError(error);

  // An unclassified failure after submission cannot
  // establish whether the server applied the operation.
  if (
    requestStarted &&
    presentation.code === PRESENTATION_CODES.UNKNOWN_ERROR
  ) {
    return createUncertainMutationPresentation();
  }

  return presentation;
}

// ============================================================
// RESOURCE REFRESH FAILURE PRESENTATION
// ============================================================

export function presentRefreshFailure({
  successful = [],
  failed = [],
  cancelled = [],
  operationSucceeded = false,
} = {}) {
  const successfulCount = Array.isArray(successful)
    ? successful.length
    : 0;

  const failedCount = Array.isArray(failed)
    ? failed.length
    : 0;

  const cancelledCount = Array.isArray(cancelled)
    ? cancelled.length
    : 0;

  if (failedCount === 0) {
    if (
      operationSucceeded &&
      cancelledCount > 0
    ) {
      return createPresentation({
        code: PRESENTATION_CODES.REFRESH_FAILED,
        severity: ERROR_SEVERITIES.WARNING,
        title: "Refresh not completed",
        message:
          "The operation succeeded, but the subsequent refresh did not complete.",
        guidance:
          "Refresh the affected resources to verify their current state.",
      });
    }

    return createSilentPresentation();
  }

  if (operationSucceeded) {
    return createPresentation({
      code: PRESENTATION_CODES.REFRESH_FAILED,
      severity: ERROR_SEVERITIES.WARNING,
      title: "Operation completed with refresh warnings",
      message:
        "The operation succeeded, but some affected resources could not be refreshed.",
      guidance:
        "Refresh the affected resources without repeating the completed operation.",
    });
  }

  if (successfulCount > 0) {
    return createPresentation({
      code: PRESENTATION_CODES.PARTIAL_REFRESH,
      severity: ERROR_SEVERITIES.WARNING,
      title: "Dashboard partially refreshed",
      message:
        "Some resources could not be refreshed.",
      guidance:
        "Previously loaded information may be outdated. Refresh the affected resources.",
    });
  }

  return createPresentation({
    code: PRESENTATION_CODES.REFRESH_FAILED,
    severity: ERROR_SEVERITIES.ERROR,
    title: "Refresh failed",
    message:
      "The requested resources could not be refreshed.",
    guidance:
      "Check the backend connection and refresh the data.",
  });
}

// ============================================================
// STRING-BASED COMPONENT COMPATIBILITY
// ============================================================

export function formatErrorMessage(presentation) {
  if (
    !presentation ||
    presentation.silent === true
  ) {
    return "";
  }

  return [
    presentation.message,
    presentation.guidance,
  ]
    .filter(
      (value) =>
        typeof value === "string" &&
        value.trim()
    )
    .join(" ");
}
