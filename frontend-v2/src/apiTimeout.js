import {
  isValidTimeout,
  isTimeoutEnabled,
} from "./apiConfig.js";

// ============================================================
// AI-ASSISTED MINI SOC
// Request Timeout Execution Utility
// ============================================================

// ============================================================
// DEADLINE ERROR
// ============================================================

export class RequestDeadlineError extends Error {
  constructor(timeoutMs) {
    super(
      "The request exceeded its configured deadline."
    );

    this.name = "RequestDeadlineError";
    this.timeoutMs = timeoutMs;
  }
}

export function isRequestDeadlineError(error) {
  return error instanceof RequestDeadlineError;
}

// ============================================================
// ABORT REASON HANDLING
// ============================================================

function getAbortReason(signal) {
  return (
    signal?.reason ??
    new DOMException(
      "The request was cancelled.",
      "AbortError"
    )
  );
}

// ============================================================
// TIMEOUT EXECUTION
// ============================================================

export async function executeWithTimeout(
  operation,
  {
    timeoutMs = 0,
    signal,
  } = {}
) {
  // Validate the operation before allocating resources.

  if (typeof operation !== "function") {
    throw new TypeError(
      "The request operation must be a function."
    );
  }

  if (!isValidTimeout(timeoutMs)) {
    throw new RangeError(
      "Invalid request timeout."
    );
  }

  // An already cancelled request must never start.

  if (signal?.aborted) {
    throw getAbortReason(signal);
  }

  // No deadline and no external cancellation:
  // execute without allocating unnecessary resources.

  if (
    !isTimeoutEnabled(timeoutMs) &&
    !signal
  ) {
    return operation(undefined);
  }

  const controller = new AbortController();

  let timerId = null;
  let interruptionReason;
  let interrupted = false;
  let rejectInterruption;

  // The interruption promise ensures that callers
  // are released even if an operation ignores abort.

  const interruptionPromise = new Promise(
    (_, reject) => {
      rejectInterruption = reject;
    }
  );

  // ==========================================================
  // INTERRUPT THE ACTIVE OPERATION
  // ==========================================================

  function interrupt(reason) {
    if (interrupted) {
      return;
    }

    interrupted = true;
    interruptionReason = reason;

    // Settle the interruption before notifying
    // the underlying operation.

    rejectInterruption(reason);

    controller.abort(reason);
  }

  // ==========================================================
  // EXTERNAL CANCELLATION
  // ==========================================================

  function handleExternalAbort() {
    interrupt(
      getAbortReason(signal)
    );
  }

  try {
    if (signal) {
      signal.addEventListener(
        "abort",
        handleExternalAbort,
        {
          once: true,
        }
      );

      // Protect against cancellation during setup.

      if (signal.aborted) {
        handleExternalAbort();
      }
    }

    // ========================================================
    // DEADLINE TIMER
    // ========================================================

    if (
      !interrupted &&
      isTimeoutEnabled(timeoutMs)
    ) {
      timerId = setTimeout(() => {
        interrupt(
          new RequestDeadlineError(
            timeoutMs
          )
        );
      }, timeoutMs);
    }

    // ========================================================
    // EXECUTE OPERATION
    // ========================================================

    const operationPromise = (async () => {
      if (interrupted) {
        throw interruptionReason;
      }

      return operation(
        controller.signal
      );
    })();

    // Race the entire operation, not only fetch().
    // The caller must include response parsing
    // inside the supplied operation.

    const result = await Promise.race([
      interruptionPromise,
      operationPromise,
    ]);

    // Never return a result after an interruption.

    if (interrupted) {
      throw interruptionReason;
    }

    return result;
  }
  catch (error) {
    // Preserve the original timeout or cancellation
    // reason even if fetch throws a generic AbortError.

    if (interrupted) {
      throw interruptionReason;
    }

    throw error;
  }
  finally {
    // ========================================================
    // RESOURCE CLEANUP
    // ========================================================

    if (timerId !== null) {
      clearTimeout(timerId);
    }

    if (signal) {
      signal.removeEventListener(
        "abort",
        handleExternalAbort
      );
    }
  }
}