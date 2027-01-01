import "./legacyAuthFixture.mjs";

import test from "node:test";
import assert from "node:assert/strict";

import {
  api,
  isAbortError,
} from "../src/api.js";

// ============================================================
// TEST HELPERS
// ============================================================

function mockFetch(t, handler) {
  const originalFetch = globalThis.fetch;

  globalThis.fetch = handler;

  t.after(() => {
    globalThis.fetch = originalFetch;
  });
}

function createResponse(data) {
  return new Response(
    JSON.stringify(data),
    {
      status: 200,

      headers: {
        "Content-Type": "application/json",
      },
    }
  );
}

function createPendingFetch(t) {
  const requests = [];

  mockFetch(t, (url, options = {}) => {
    return new Promise((resolve, reject) => {
      const signal = options.signal;

      const entry = {
        url,
        signal,
        aborted: false,

        resolve(data) {
          signal?.removeEventListener(
            "abort",
            handleAbort
          );

          resolve(createResponse(data));
        },
      };

      function handleAbort() {
        entry.aborted = true;

        reject(
          signal.reason ??
            new DOMException(
              "Cancelled",
              "AbortError"
            )
        );
      }

      requests.push(entry);

      if (signal?.aborted) {
        handleAbort();
      } else {
        signal?.addEventListener(
          "abort",
          handleAbort,
          { once: true }
        );
      }
    });
  });

  return requests;
}

// ============================================================
// TEST 1: ALREADY ABORTED SIGNAL
// ============================================================

test(
  "Already aborted signals do not start HTTP requests",
  async (t) => {
    let requestCount = 0;

    mockFetch(t, async () => {
      requestCount += 1;

      return createResponse({
        total: 10,
      });
    });

    const controller =
      new AbortController();

    controller.abort();

    await assert.rejects(
      api.alertStats({
        signal: controller.signal,
      }),
      {
        name: "AbortError",
      }
    );

    assert.equal(requestCount, 0);
  }
);

// ============================================================
// TEST 2: SINGLE SUBSCRIBER CANCELLATION
// ============================================================

test(
  "Cancelling a single subscriber aborts its HTTP request",
  async (t) => {
    const requests =
      createPendingFetch(t);

    const controller =
      new AbortController();

    const pending = api.alertStats({
      signal: controller.signal,
    });

    assert.equal(requests.length, 1);

    const rejection = assert.rejects(
      pending,
      {
        name: "AbortError",
      }
    );

    controller.abort();

    await rejection;

    assert.equal(
      requests[0].aborted,
      true
    );
  }
);

// ============================================================
// TEST 3: SHARED REQUEST CANCELLATION
// ============================================================

test(
  "Cancelling one subscriber preserves the other subscriber",
  async (t) => {
    const requests =
      createPendingFetch(t);

    const controllerA =
      new AbortController();

    const controllerB =
      new AbortController();

    const requestA = api.alertStats({
      signal: controllerA.signal,
    });

    const requestB = api.alertStats({
      signal: controllerB.signal,
    });

    assert.equal(requests.length, 1);

    const rejection = assert.rejects(
      requestA,
      {
        name: "AbortError",
      }
    );

    controllerA.abort();

    await rejection;

    assert.equal(
      requests[0].aborted,
      false
    );

    requests[0].resolve({
      total: 20,
    });

    const result = await requestB;

    assert.equal(result.total, 20);
  }
);

// ============================================================
// TEST 4: ALL SUBSCRIBERS CANCEL
// ============================================================

test(
  "Underlying fetch aborts when all subscribers cancel",
  async (t) => {
    const requests =
      createPendingFetch(t);

    const controllerA =
      new AbortController();

    const controllerB =
      new AbortController();

    const requestA = api.alertStats({
      signal: controllerA.signal,
    });

    const requestB = api.alertStats({
      signal: controllerB.signal,
    });

    assert.equal(requests.length, 1);

    const rejectionA = assert.rejects(
      requestA,
      {
        name: "AbortError",
      }
    );

    const rejectionB = assert.rejects(
      requestB,
      {
        name: "AbortError",
      }
    );

    controllerA.abort();

    assert.equal(
      requests[0].aborted,
      false
    );

    controllerB.abort();

    await Promise.all([
      rejectionA,
      rejectionB,
    ]);

    assert.equal(
      requests[0].aborted,
      true
    );
  }
);

// ============================================================
// TEST 5: NON-CANCELLABLE CALLER PROTECTION
// ============================================================

test(
  "A caller without a signal remains protected",
  async (t) => {
    const requests =
      createPendingFetch(t);

    const controller =
      new AbortController();

    const requestA = api.alertStats();

    const requestB = api.alertStats({
      signal: controller.signal,
    });

    assert.equal(requests.length, 1);

    const rejection = assert.rejects(
      requestB,
      {
        name: "AbortError",
      }
    );

    controller.abort();

    await rejection;

    assert.equal(
      requests[0].aborted,
      false
    );

    requests[0].resolve({
      total: 30,
    });

    const result = await requestA;

    assert.equal(result.total, 30);
  }
);

// ============================================================
// TEST 6: FRESH REQUEST AFTER CANCELLATION
// ============================================================

test(
  "A cancelled request does not block a new request",
  async (t) => {
    const requests =
      createPendingFetch(t);

    const controller =
      new AbortController();

    const oldRequest = api.alertStats({
      signal: controller.signal,
    });

    const rejection = assert.rejects(
      oldRequest,
      {
        name: "AbortError",
      }
    );

    controller.abort();

    await rejection;

    const newRequest =
      api.alertStats();

    assert.equal(requests.length, 2);

    requests[1].resolve({
      total: 40,
    });

    const result = await newRequest;

    assert.equal(result.total, 40);
  }
);

// ============================================================
// TEST 7: CANCELLATION AFTER COMPLETION
// ============================================================

test(
  "Cancelling a completed request has no effect",
  async (t) => {
    const requests =
      createPendingFetch(t);

    const controller =
      new AbortController();

    const pending = api.alertStats({
      signal: controller.signal,
    });

    requests[0].resolve({
      total: 50,
    });

    const result = await pending;

    controller.abort();

    assert.equal(result.total, 50);

    assert.equal(
      requests[0].aborted,
      false
    );

    assert.equal(
      requests[0].signal.aborted,
      false
    );
  }
);

// ============================================================
// TEST 8: ABORT ERROR CLASSIFICATION
// ============================================================

test(
  "Abort errors are correctly classified",
  () => {
    const abortError =
      new DOMException(
        "Request cancelled",
        "AbortError"
      );

    const networkError =
      new TypeError(
        "Failed to fetch"
      );

    assert.equal(
      isAbortError(abortError),
      true
    );

    assert.equal(
      isAbortError(networkError),
      false
    );

    assert.equal(
      isAbortError(null),
      false
    );
  }
);
