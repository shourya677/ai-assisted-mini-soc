import { readCsrfToken } from "./authCredentials.js";

export function createSessionLifecycle(
  {
    readCredential = readCsrfToken,
  } = {}
) {
  let generation = 0;
  let controller = new AbortController();

  const listeners = new Set();

  function capture() {
    return Object.freeze({
      generation,
      signal: controller.signal,
      credential: readCredential(),
    });
  }

  function isCurrent(snapshot) {
    return (
      snapshot !== null &&
      typeof snapshot === "object" &&
      snapshot.generation === generation &&
      snapshot.signal === controller.signal &&
      !snapshot.signal.aborted &&
      snapshot.credential === readCredential()
    );
  }

  function assertCurrent(snapshot) {
    if (!isCurrent(snapshot)) {
      throw new DOMException(
        "The authentication session has changed.",
        "AbortError"
      );
    }
  }

  function invalidate(reason = "session_changed") {
    const previousController = controller;

    generation += 1;
    controller = new AbortController();

    previousController.abort(
      new DOMException(
        "The authentication session has changed.",
        "AbortError"
      )
    );

    const event = Object.freeze({
      generation,
      reason,
    });

    for (const listener of [...listeners]) {
      try {
        listener(event);
      } catch {
        // One failing subscriber must not prevent
        // session invalidation or other notifications.
      }
    }

    return generation;
  }

  function subscribe(listener) {
    if (typeof listener !== "function") {
      throw new TypeError(
        "A session listener must be a function."
      );
    }

    listeners.add(listener);

    return () => {
      listeners.delete(listener);
    };
  }

  function getGeneration() {
    return generation;
  }

  return Object.freeze({
    capture,
    isCurrent,
    assertCurrent,
    invalidate,
    subscribe,
    getGeneration,
  });
}

export const sessionLifecycle =
  createSessionLifecycle();

export function isProtectedEndpoint(endpoint) {
  const path = endpoint
    .split("?")[0]
    .replace(/\/+$/, "") || "/";

  return ![
    "/",
    "/health",
    "/auth/login",
    "/auth/me",
    "/auth/logout",
  ].includes(path);
}

export function combineSessionSignal(
  sessionSignal,
  callerSignal
) {
  if (!callerSignal) {
    return sessionSignal;
  }

  return AbortSignal.any([
    sessionSignal,
    callerSignal,
  ]);
}
