import {
  sessionLifecycle,
  isProtectedEndpoint,
  combineSessionSignal,
} from "./sessionLifecycle.js";

import {
  createCredentialOptions,
  MissingCsrfTokenError,
} from "./authCredentials.js";

import { waitForRetry } from "./apiBackoff.js";
import { getRetryDecision } from "./apiRetryPolicy.js";
import { createMutationTracker } from "./apiMutationTracker.js";
import { API_RETRY_CONFIG } from "./apiRetryConfig.js";
import {
  getRequestTimeout,
} from "./apiConfig.js";

import {
  executeWithTimeout,
  isRequestDeadlineError,
} from "./apiTimeout.js";

import {
  createHttpError,
  createNetworkError,
  createTimeoutError,
  createInvalidResponseError,
  createUnknownError,
  isMutationMethod,
} from "./apiErrors.js";


const API_BASE = "/api";

// ============================================================
// IN-FLIGHT REQUEST REGISTRY
// ============================================================

const inFlightRequests = new Map();

sessionLifecycle.subscribe(() => {
  for (const entry of inFlightRequests.values()) {
    entry.controller.abort();
  }

  inFlightRequests.clear();
});

let observedSession = sessionLifecycle.capture();

function captureProtectedSession() {
  if (!sessionLifecycle.isCurrent(observedSession)) {
    if (
      observedSession.generation ===
      sessionLifecycle.getGeneration()
    ) {
      sessionLifecycle.invalidate("credential_changed");
    }

    observedSession = sessionLifecycle.capture();
  }

  return observedSession;
}


const mutationTracker = createMutationTracker();

// ============================================================
// CANCELLATION HELPERS
// ============================================================

function createAbortError(signal) {
  return (
    signal?.reason ??
    new DOMException(
      "The request was cancelled.",
      "AbortError"
    )
  );
}

export function isAbortError(error) {
  return error?.name === "AbortError";
}

// ============================================================
// HTTP REQUEST EXECUTION
// ============================================================

async function executeHttpRequest(
  endpoint,
  options = {},
  responseMode = "json"
) {
  const method = String(
    options.method || "GET"
  ).toUpperCase();

  const signal = options.signal;

  // Preserve cancellation before request execution.
  if (signal?.aborted) {
    throw createAbortError(signal);
  }

  let credentialOptions;

  try {
    credentialOptions = createCredentialOptions(
      endpoint,
      options
    );
  } catch (error) {
    if (error instanceof MissingCsrfTokenError) {
      throw createHttpError({
        status: 403,
        method,
        endpoint,
      });
    }

    throw createUnknownError({
      method,
      endpoint,
      outcomeUnknown: false,
    });
  }

  let response;

  // Stage 1: Execute the HTTP request.
  try {
    response = await fetch(
      `${API_BASE}${endpoint}`,
      credentialOptions
    );
  } catch (error) {
    if (signal?.aborted) {
      throw createAbortError(signal);
    }

    if (isAbortError(error)) {
      throw error;
    }

    // Fetch normally reports transport failures
    // using TypeError.
    if (error instanceof TypeError) {
      throw createNetworkError({
        method,
        endpoint,
      });
    }

    // Do not expose arbitrary exception messages.
    throw createUnknownError({
      method,
      endpoint,
      outcomeUnknown: isMutationMethod(method),
    });
  }

  // Preserve cancellation after receiving headers.
  if (signal?.aborted) {
    throw createAbortError(signal);
  }

  // Stage 2: Validate the HTTP response.
  if (
    !response ||
    typeof response.ok !== "boolean" ||
    !Number.isInteger(response.status)
  ) {
    throw createInvalidResponseError({
      method,
      endpoint,
    });
  }

  // Stage 3: Classify unsuccessful HTTP responses.
  // Never expose raw backend error bodies.
  if (!response.ok) {
    const retryAfter =
      response.headers?.get?.("retry-after") ??
      null;

    throw createHttpError({
      status: response.status,
      method,
      endpoint,
      retryAfter,
    });
  }

  // Stage 4: Parse successful response bodies.
  let result;

  try {
    if (responseMode === "auto") {
      const contentType = (
        response.headers?.get?.("content-type") ||
        ""
      ).toLowerCase();

      const isJson =
        contentType.includes("application/json") ||
        contentType.includes("+json");

      result = isJson
        ? await response.json()
        : await response.text();
    } else {
      result = await response.json();
    }
  } catch (error) {
    if (signal?.aborted) {
      throw createAbortError(signal);
    }

    if (isAbortError(error)) {
      throw error;
    }

    // Invalid JSON is a response-format failure.
    if (error instanceof SyntaxError) {
      throw createInvalidResponseError({
        method,
        endpoint,
        status: response.status,
      });
    }

    // A connection can fail while reading a body.
    if (error instanceof TypeError) {
      throw createNetworkError({
        method,
        endpoint,
      });
    }

    throw createInvalidResponseError({
      method,
      endpoint,
      status: response.status,
    });
  }

  // Prevent cancelled requests from returning data.
  if (signal?.aborted) {
    throw createAbortError(signal);
  }

  return result;
}

// ============================================================
// SHARED GET REQUEST MANAGEMENT
// ============================================================

// ============================================================
// TIMEOUT-AWARE REQUEST EXECUTION
// ============================================================

async function executeRequest(
  endpoint,
  options = {},
  responseMode = "json"
) {
  const method = String(
    options.method || "GET"
  ).toUpperCase();

  const protectedSnapshot =
    isProtectedEndpoint(endpoint)
      ? captureProtectedSession()
      : null;

  const externalSignal = protectedSnapshot
    ? combineSessionSignal(
        protectedSnapshot.signal,
        options.signal
      )
    : options.signal;

  if (externalSignal?.aborted) {
    throw createAbortError(externalSignal);
  }

  const timeoutMs = getRequestTimeout(
    endpoint,
    method
  );

  const readSnapshot =
    method === "GET"
      ? mutationTracker.captureRead()
      : null;

  const startedAt = performance.now();

  function getRemainingTime() {
    return Math.max(
      0,
      timeoutMs - (performance.now() - startedAt)
    );
  }

  try {
    return await executeWithTimeout(
      async (requestSignal) => {
        const requestOptions = { ...options };

        if (requestSignal) {
          requestOptions.signal = requestSignal;
        }

        let retryCount = 0;

        while (true) {
          if (requestSignal?.aborted) {
            throw createAbortError(requestSignal);
          }

          try {
            if (protectedSnapshot) {
              sessionLifecycle.assertCurrent(
                protectedSnapshot
              );
            }

            const result = await executeHttpRequest(
              endpoint,
              requestOptions,
              responseMode
            );

            if (protectedSnapshot) {
              sessionLifecycle.assertCurrent(
                protectedSnapshot
              );
            }

            return result;
          } catch (error) {
            if (requestSignal?.aborted) {
              throw createAbortError(requestSignal);
            }

            if (
              method !== "GET" ||
              !mutationTracker.canRetry(readSnapshot)
            ) {
              throw error;
            }

            const decision = getRetryDecision({
              error,
              method,
              retryCount,
              remainingMs: getRemainingTime(),
              signal: requestSignal,
            });

            if (!decision.allowed) {
              throw error;
            }

            await waitForRetry(decision.delayMs, {
              signal: requestSignal,
            });

            if (requestSignal?.aborted) {
              throw createAbortError(requestSignal);
            }

            if (
              !mutationTracker.canRetry(readSnapshot) ||
              getRemainingTime() <
                API_RETRY_CONFIG.MIN_REMAINING_ATTEMPT_MS
            ) {
              throw error;
            }

            retryCount += 1;
          }
        }
      },
      {
        timeoutMs,
        signal: externalSignal,
      }
    );
  } catch (error) {
    if (isRequestDeadlineError(error)) {
      if (
        externalSignal?.aborted &&
        error === externalSignal.reason
      ) {
        throw error;
      }

      throw createTimeoutError({
        method,
        endpoint,
      });
    }

    throw error;
  }
}

function createSharedRequest(requestKey, endpoint) {
  const controller = new AbortController();

  const entry = {
    controller,
    promise: null,
    subscribers: 0,
    hasUncancelledCaller: false,
    settled: false,
  };

  entry.promise = executeRequest(endpoint, {
    method: "GET",
    signal: controller.signal,
  }).finally(() => {
    entry.settled = true;

    // An older request must not remove a newer entry.
    if (
      inFlightRequests.get(requestKey) === entry
    ) {
      inFlightRequests.delete(requestKey);
    }
  });

  inFlightRequests.set(requestKey, entry);

  return entry;
}

// ============================================================
// SUBSCRIBER CANCELLATION
// ============================================================

function subscribeToRequest(
  requestKey,
  entry,
  signal
) {
  // Callers without a cancellation signal retain
  // the original shared Promise behavior.
  if (!signal) {
    entry.hasUncancelledCaller = true;

    return entry.promise;
  }

  if (signal.aborted) {
    return Promise.reject(
      createAbortError(signal)
    );
  }

  entry.subscribers += 1;

  return new Promise((resolve, reject) => {
    let finished = false;

    function cleanup() {
      if (finished) {
        return false;
      }

      finished = true;

      signal.removeEventListener(
        "abort",
        handleAbort
      );

      entry.subscribers -= 1;

      return true;
    }

    function handleAbort() {
      if (!cleanup()) {
        return;
      }

      reject(createAbortError(signal));

      // Cancel the shared HTTP request only when
      // no remaining caller needs its response.
      if (
        !entry.settled &&
        entry.subscribers === 0 &&
        !entry.hasUncancelledCaller
      ) {
        if (
          inFlightRequests.get(requestKey) === entry
        ) {
          inFlightRequests.delete(requestKey);
        }

        entry.controller.abort();
      }
    }

    signal.addEventListener(
      "abort",
      handleAbort,
      { once: true }
    );

    entry.promise.then(
      (result) => {
        if (cleanup()) {
          resolve(result);
        }
      },

      (error) => {
        if (cleanup()) {
          reject(error);
        }
      }
    );

    // Defensive check after listener registration.
    if (signal.aborted) {
      handleAbort();
    }
  });
}

// ============================================================
// CENTRALIZED REQUEST MANAGER
// ============================================================

function requestInternal(endpoint, options = {}, responseMode = "json") {
  const method = (
    options.method || "GET"
  ).toUpperCase();

  const signal = options.signal;

  if (signal?.aborted) {
    return Promise.reject(
      createAbortError(signal)
    );
  }

  const isGetRequest = method === "GET";

  // POST, PATCH and other mutations are never
  // deduplicated.
  if (!isGetRequest) {
    const mutationToken = mutationTracker.beginMutation();

    inFlightRequests.clear();

    return executeRequest(
      endpoint,
      options,
      responseMode
    ).finally(() => {
      mutationTracker.endMutation(mutationToken);

      inFlightRequests.clear();
    });
  }

  // Only compatible GET requests can be shared.
  const canDeduplicate =
    responseMode === "json" &&
    !mutationTracker.hasActiveMutations() &&
    Object.keys(options).every(
      (key) =>
        key === "method" ||
        key === "signal"
    );

  if (!canDeduplicate) {
    return executeRequest(
      endpoint,
      options,
      responseMode
    );
  }

  const requestKey = `${method}:${endpoint}`;

  let entry =
    inFlightRequests.get(requestKey);

  if (
    !entry ||
    entry.settled ||
    entry.controller.signal.aborted
  ) {
    entry = createSharedRequest(
      requestKey,
      endpoint
    );
  }

  return subscribeToRequest(
    requestKey,
    entry,
    signal
  );
}

// ============================================================
// PUBLIC API METHODS
// ============================================================


// ============================================================
// AUTHENTICATION RESPONSE VALIDATION
// ============================================================

function validateAuthenticatedUser(
  user,
  method,
  endpoint
) {
  const valid =
    user !== null &&
    typeof user === "object" &&
    !Array.isArray(user) &&
    Number.isSafeInteger(user.user_id) &&
    user.user_id > 0 &&
    typeof user.username === "string" &&
    user.username.length >= 3 &&
    user.username.length <= 64 &&
    /^[A-Za-z0-9_.-]+$/.test(user.username) &&
    !/\s/.test(user.username) &&
    ["ADMIN", "ANALYST", "VIEWER"].includes(user.role) &&
    Number.isSafeInteger(user.expires_at) &&
    user.expires_at > 0;

  if (!valid) {
    throw createInvalidResponseError({
      method,
      endpoint,
    });
  }

  return {
    user_id: user.user_id,
    username: user.username,
    role: user.role,
    expires_at: user.expires_at,
  };
}


// ============================================================
// SESSION-AWARE REQUEST BOUNDARY
// ============================================================

function request(
  endpoint,
  options = {},
  responseMode = "json"
) {
  if (!isProtectedEndpoint(endpoint)) {
    return requestInternal(
      endpoint,
      options,
      responseMode
    );
  }

  const snapshot = captureProtectedSession();

  const requestOptions = {
    ...options,
    signal: combineSessionSignal(
      snapshot.signal,
      options.signal
    ),
  };

  return requestInternal(
    endpoint,
    requestOptions,
    responseMode
  ).then(
    (result) => {
      sessionLifecycle.assertCurrent(snapshot);

      return result;
    },

    (error) => {
      if (!sessionLifecycle.isCurrent(snapshot)) {
        if (
          snapshot.generation ===
          sessionLifecycle.getGeneration()
        ) {
          sessionLifecycle.invalidate(
            "credential_changed"
          );
        }

        sessionLifecycle.assertCurrent(snapshot);
      }

      if (error?.status === 401) {
        sessionLifecycle.invalidate(
          "session_expired"
        );
      }

      throw error;
    }
  );
}

export const api = {

  // ----------------------------------------------------------
  // AUTHENTICATION
  // ----------------------------------------------------------

  login: async (
    username,
    password,
    { signal } = {}
  ) => {
    const endpoint = "/auth/login";

    sessionLifecycle.invalidate("login_started");

    const result = await request(
      endpoint,
      {
        method: "POST",
        signal,
        headers: {
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          username,
          password,
        }),
      }
    );

    if (result?.status !== "authenticated") {
      throw createInvalidResponseError({
        method: "POST",
        endpoint,
      });
    }

    const user = validateAuthenticatedUser(
      result.user,
      "POST",
      endpoint
    );

    sessionLifecycle.invalidate("login_completed");

    return user;
  },

  currentUser: async ({ signal } = {}) => {
    const endpoint = "/auth/me";

    const result = await request(
      endpoint,
      { signal }
    );

    return validateAuthenticatedUser(
      result,
      "GET",
      endpoint
    );
  },

  logout: async ({ signal } = {}) => {
    const endpoint = "/auth/logout";

    sessionLifecycle.invalidate("logout_started");

    const result = await request(
      endpoint,
      {
        method: "POST",
        signal,
      }
    );

    if (result?.status !== "logged_out") {
      throw createInvalidResponseError({
        method: "POST",
        endpoint,
      });
    }

    sessionLifecycle.invalidate("logout_completed");

    return {
      status: "logged_out",
    };
  },


  // ----------------------------------------------------------
  // SYSTEM HEALTH
  // ----------------------------------------------------------

  health: ({ signal } = {}) =>
    request("/health", { signal }),

  // ----------------------------------------------------------
  // DASHBOARD
  // ----------------------------------------------------------

  alertStats: ({ signal } = {}) =>
    request("/alerts/stats", { signal }),

  alerts: ({ signal } = {}) =>
    request("/alerts?limit=10", { signal }),

  // ----------------------------------------------------------
  // SECURITY ALERT MANAGEMENT
  // ----------------------------------------------------------

  listAlerts: ({
    severity = "",
    status = "",
    sourceIp = "",
    limit = 10,
    offset = 0,
    signal,
  } = {}) => {
    const params = new URLSearchParams();

    if (severity) {
      params.set("severity", severity);
    }

    if (status) {
      params.set("status", status);
    }

    if (sourceIp.trim()) {
      params.set(
        "source_ip",
        sourceIp.trim()
      );
    }

    params.set("limit", String(limit));
    params.set("offset", String(offset));

    return request(
      `/alerts?${params.toString()}`,
      { signal }
    );
  },

  alertById: (
    alertId,
    { signal } = {}
  ) =>
    request(
      `/alerts/${encodeURIComponent(alertId)}`,
      { signal }
    ),

  acknowledgeAlert: (alertId) =>
    request(
      `/alerts/${encodeURIComponent(alertId)}/acknowledge`,
      {
        method: "POST",
      }
    ),

  resolveAlert: (alertId) =>
    request(
      `/alerts/${encodeURIComponent(alertId)}/resolve`,
      {
        method: "POST",
      }
    ),

  // ----------------------------------------------------------
  // INCIDENT MANAGEMENT
  // ----------------------------------------------------------

  incidents: ({ signal } = {}) =>
    request("/incidents", { signal }),

  updateIncidentStatus: (
    incidentId,
    status
  ) =>
    request(
      `/incidents/${encodeURIComponent(incidentId)}/status`,
      {
        method: "PATCH",

        headers: {
          "Content-Type": "application/json",
        },

        body: JSON.stringify({
          status,
        }),
      }
    ),

  // ----------------------------------------------------------
  // CONVENTIONAL LOG ANALYSIS
  // ----------------------------------------------------------

  analyzeLogFile: (file) => {
    if (!file) {
      throw new Error(
        "Please select a log file first."
      );
    }

    const allowedExtensions = [
      ".log",
      ".txt",
      ".csv",
      ".json",
    ];

    const fileName = file.name.toLowerCase();

    const lastDot = fileName.lastIndexOf(".");

    const extension =
      lastDot >= 0
        ? fileName.slice(lastDot)
        : "";

    if (!allowedExtensions.includes(extension)) {
      throw new Error(
        "Unsupported file type. Upload a .log, .txt, .csv, or .json file."
      );
    }

    if (file.size === 0) {
      throw new Error(
        "The selected file is empty."
      );
    }

    const formData = new FormData();

    formData.append("file", file);

    // Uploads are not automatically retried or cancelled.
    return request(
      "/logs/analyze",
      {
        method: "POST",
        body: formData,
      },
      "auto"
    );
  },

  // ----------------------------------------------------------
  // ML DETECTION API
  // ----------------------------------------------------------

  mlAlertStats: ({ signal } = {}) =>
    request("/ml-alerts/stats", { signal }),

  listMlAlerts: ({
    sourceUser = "",
    sourceComputer = "",
    limit = 10,
    offset = 0,
    signal,
  } = {}) => {
    const params = new URLSearchParams();

    if (sourceUser.trim()) {
      params.set(
        "source_user",
        sourceUser.trim()
      );
    }

    if (sourceComputer.trim()) {
      params.set(
        "source_computer",
        sourceComputer.trim()
      );
    }

    params.set("limit", String(limit));
    params.set("offset", String(offset));

    return request(
      `/ml-alerts?${params.toString()}`,
      { signal }
    );
  },

  mlAlertById: (
    alertId,
    { signal } = {}
  ) =>
    request(
      `/ml-alerts/${encodeURIComponent(alertId)}`,
      { signal }
    ),

  // ----------------------------------------------------------
  // ML FILE ANALYSIS
  // ----------------------------------------------------------

  analyzeMlFile: (file) => {
    if (!file) {
      throw new Error(
        "Please select a CSV file."
      );
    }

    if (
      !file.name.toLowerCase().endsWith(".csv")
    ) {
      throw new Error(
        "Only CSV files are allowed for ML detection."
      );
    }

    if (file.size === 0) {
      throw new Error(
        "The selected CSV file is empty."
      );
    }

    const formData = new FormData();

    formData.append("file", file);

    return request(
      "/ml-detection/analyze",
      {
        method: "POST",
        body: formData,
      }
    );
  },
};
