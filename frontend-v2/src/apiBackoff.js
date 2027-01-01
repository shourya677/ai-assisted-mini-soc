// ============================================================
// API RETRY BACKOFF UTILITY
// ============================================================
//
// Provides cancellation-aware delays between HTTP attempts.
//
// Responsibilities:
// - Validate configured retry delays.
// - Wait without blocking the JavaScript event loop.
// - Respond immediately to cancellation.
// - Preserve the original cancellation reason.
// - Remove timers and event listeners after settlement.
//
// This module does not execute HTTP requests.
// It does not determine retry eligibility.
// It does not modify the overall request deadline.
// ============================================================

import {
  API_RETRY_CONFIG,
  isPermittedRetryDelay,
} from "./apiRetryConfig.js";

// ============================================================
// CANCELLATION REASON
// ============================================================

function getAbortReason(signal) {
  if (
    signal &&
    signal.reason !== undefined
  ) {
    return signal.reason;
  }

  return new DOMException(
    "The retry delay was cancelled.",
    "AbortError"
  );
}

// ============================================================
// CANCELLATION-AWARE RETRY DELAY
// ============================================================

export async function waitForRetry(
  delayMs = API_RETRY_CONFIG.BASE_DELAY_MS,
  { signal } = {}
) {
  // Reject invalid or excessive delays.

  if (!isPermittedRetryDelay(delayMs)) {
    throw new RangeError(
      "Invalid API retry delay."
    );
  }

  // Never schedule a delay for an already cancelled request.

  if (signal?.aborted) {
    throw getAbortReason(signal);
  }

  // A zero-delay backoff does not require a timer.

  if (delayMs === 0) {
    return;
  }

  return new Promise((resolve, reject) => {
    let timerId = null;
    let settled = false;

    // ========================================================
    // CLEANUP
    // ========================================================

    function cleanup() {
      if (timerId !== null) {
        clearTimeout(timerId);
        timerId = null;
      }

      if (signal) {
        signal.removeEventListener(
          "abort",
          handleAbort
        );
      }
    }

    // ========================================================
    // SUCCESSFUL DELAY COMPLETION
    // ========================================================

    function handleComplete() {
      if (settled) {
        return;
      }

      // Protect against cancellation observed at completion.

      if (signal?.aborted) {
        handleAbort();
        return;
      }

      settled = true;

      cleanup();

      resolve();
    }

    // ========================================================
    // CANCELLATION HANDLING
    // ========================================================

    function handleAbort() {
      if (settled) {
        return;
      }

      settled = true;

      const reason = getAbortReason(signal);

      cleanup();

      reject(reason);
    }

    // ========================================================
    // REGISTER CANCELLATION LISTENER
    // ========================================================

    if (signal) {
      signal.addEventListener(
        "abort",
        handleAbort,
        { once: true }
      );

      // Recheck after listener registration.

      if (signal.aborted) {
        handleAbort();
        return;
      }
    }

    // ========================================================
    // SCHEDULE BACKOFF
    // ========================================================

    try {
      timerId = setTimeout(
        handleComplete,
        delayMs
      );
    } catch (error) {
      settled = true;

      cleanup();

      reject(error);
    }
  });
}