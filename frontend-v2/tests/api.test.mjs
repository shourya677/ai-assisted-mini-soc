import "./legacyAuthFixture.mjs";


/* global process */

import test from "node:test";
import assert from "node:assert/strict";

import { api } from "../src/api.js";

// ============================================================
// TEST HELPERS
// ============================================================

function createResponse(data, status = 200) {
  return new Response(
    JSON.stringify(data),
    {
      status,
      headers: {
        "Content-Type": "application/json",
      },
    }
  );
}

function delay(ms = 20) {
  return new Promise((resolve) => {
    setTimeout(resolve, ms);
  });
}

function mockFetch(t, handler) {
  const originalFetch = globalThis.fetch;

  globalThis.fetch = handler;

  t.after(() => {
    globalThis.fetch = originalFetch;
  });
}

// ============================================================
// TEST 1: IDENTICAL GET REQUEST DEDUPLICATION
// ============================================================

test(
  "Identical concurrent GET requests are deduplicated",
  async (t) => {
    let requestCount = 0;

    mockFetch(t, async () => {
      requestCount += 1;

      await delay();

      return createResponse({
        total: 10,
      });
    });

    const results = await Promise.all([
      api.alertStats(),
      api.alertStats(),
      api.alertStats(),
    ]);

    assert.equal(requestCount, 1);

    assert.equal(results.length, 3);

    for (const result of results) {
      assert.equal(result.total, 10);
    }
  }
);

// ============================================================
// TEST 2: DIFFERENT GET ENDPOINTS
// ============================================================

test(
  "Different GET endpoints remain independent",
  async (t) => {
    let requestCount = 0;

    mockFetch(t, async (url) => {
      requestCount += 1;

      await delay();

      return createResponse({
        endpoint: url,
      });
    });

    const results = await Promise.all([
      api.health(),
      api.alertStats(),
      api.mlAlertStats(),
    ]);

    assert.equal(requestCount, 3);

    assert.equal(
      results[0].endpoint,
      "/api/health"
    );

    assert.equal(
      results[1].endpoint,
      "/api/alerts/stats"
    );

    assert.equal(
      results[2].endpoint,
      "/api/ml-alerts/stats"
    );
  }
);

// ============================================================
// TEST 3: FRESH REQUEST AFTER COMPLETION
// ============================================================

test(
  "Completed GET requests are not permanently cached",
  async (t) => {
    let requestCount = 0;

    mockFetch(t, async () => {
      requestCount += 1;

      return createResponse({
        count: requestCount,
      });
    });

    const first = await api.alertStats();

    const second = await api.alertStats();

    assert.equal(requestCount, 2);

    assert.equal(first.count, 1);

    assert.equal(second.count, 2);
  }
);

// ============================================================
// TEST 4: DIFFERENT FILTER PARAMETERS
// ============================================================

test(
  "Different alert filters are not deduplicated",
  async (t) => {
    let requestCount = 0;

    mockFetch(t, async (url) => {
      requestCount += 1;

      await delay();

      return createResponse({
        endpoint: url,
      });
    });

    const results = await Promise.all([
      api.listAlerts({
        severity: "HIGH",
      }),

      api.listAlerts({
        severity: "LOW",
      }),
    ]);

    assert.equal(requestCount, 2);

    assert.notEqual(
      results[0].endpoint,
      results[1].endpoint
    );
  }
);

// ============================================================
// TEST 5: IDENTICAL FILTER PARAMETERS
// ============================================================

test(
  "Identical filtered requests are deduplicated",
  async (t) => {
    let requestCount = 0;

    mockFetch(t, async () => {
      requestCount += 1;

      await delay();

      return createResponse({
        alerts: [],
      });
    });

    await Promise.all([
      api.listAlerts({
        severity: "HIGH",
        limit: 11,
        offset: 0,
      }),

      api.listAlerts({
        severity: "HIGH",
        limit: 11,
        offset: 0,
      }),
    ]);

    assert.equal(requestCount, 1);
  }
);

// ============================================================
// TEST 6: POST REQUEST INDEPENDENCE
// ============================================================

test(
  "POST requests are never deduplicated",
  async (t) => {
    let requestCount = 0;

    mockFetch(t, async (url, options) => {
      requestCount += 1;

      assert.equal(
        options.method,
        "POST"
      );

      await delay();

      return createResponse({
        success: true,
        endpoint: url,
      });
    });

    await Promise.all([
      api.acknowledgeAlert(1),
      api.acknowledgeAlert(1),
    ]);

    assert.equal(requestCount, 2);
  }
);

// ============================================================
// TEST 7: PATCH REQUEST INDEPENDENCE
// ============================================================

test(
  "PATCH requests are never deduplicated",
  async (t) => {
    let requestCount = 0;

    mockFetch(t, async (url, options) => {
      requestCount += 1;

      assert.equal(
        options.method,
        "PATCH"
      );

      await delay();

      return createResponse({
        success: true,
        endpoint: url,
      });
    });

    await Promise.all([
      api.updateIncidentStatus(
        "INC-1",
        "INVESTIGATING"
      ),

      api.updateIncidentStatus(
        "INC-1",
        "RESOLVED"
      ),
    ]);

    assert.equal(requestCount, 2);
  }
);

// ============================================================
// TEST 8: HTTP ERROR RECOVERY
// ============================================================

test(
  "Failed requests are removed from the registry",
  async (t) => {
    let requestCount = 0;

    mockFetch(t, async () => {
      requestCount += 1;

      if (requestCount === 1) {
        return createResponse(
          {
            detail: "Temporary server error",
          },
          500
        );
      }

      return createResponse({
        total: 5,
      });
    });

    await assert.rejects(
      api.alertStats(),
      { name: "ApiError", code: "SERVER_ERROR", status: 500 }
    );

    const result = await api.alertStats();

    assert.equal(requestCount, 2);

    assert.equal(result.total, 5);
  }
);

// ============================================================
// TEST 9: NETWORK ERROR RECOVERY
// ============================================================

test(
  "Network failures do not block future requests",
  async (t) => {
    let requestCount = 0;

    mockFetch(t, async () => {
      requestCount += 1;

      if (requestCount <= 2) {
        throw new TypeError(
          "Failed to fetch"
        );
      }

      return createResponse({
        status: "healthy",
      });
    });

    await assert.rejects(
      api.health(),
      { name: "ApiError", code: "NETWORK_ERROR", outcomeUnknown: false }
    );

    assert.equal(requestCount, 2);

    const result = await api.health();

    assert.equal(requestCount, 3);

    assert.equal(
      result.status,
      "healthy"
    );
  }
);

// ============================================================
// TEST 10: MUTATION INVALIDATION
// ============================================================

test(
  "Reads after mutations do not reuse old pending requests",
  async (t) => {
    let getCount = 0;
    let postCount = 0;
    let releaseFirstGet;

    const firstGetGate = new Promise(
      (resolve) => {
        releaseFirstGet = resolve;
      }
    );

    mockFetch(t, async (url, options = {}) => {
      if (options.method === "POST") {
        postCount += 1;

        return createResponse({
          success: true,
        });
      }

      getCount += 1;

      const currentCount = getCount;

      if (currentCount === 1) {
        await firstGetGate;
      }

      return createResponse({
        count: currentCount,
      });
    });

    const oldRequest = api.alertStats();

    try {
      await api.acknowledgeAlert(1);

      const freshResult =
        await api.alertStats();

      assert.equal(getCount, 2);

      assert.equal(postCount, 1);

      assert.equal(
        freshResult.count,
        2
      );
    } finally {
      releaseFirstGet();

      await oldRequest;
    }
  }
);

// ============================================================
// TEST 11: SHARED REQUEST FAILURE
// ============================================================

test(
  "Concurrent callers receive the same request failure",
  async (t) => {
    let requestCount = 0;

    mockFetch(t, async () => {
      requestCount += 1;

      await delay();

      return createResponse(
        {
          detail: "Service unavailable",
        },
        503
      );
    });

    const results = await Promise.allSettled([
      api.alertStats(),
      api.alertStats(),
      api.alertStats(),
    ]);

    assert.equal(requestCount, 2);

    for (const result of results) {
      assert.equal(
        result.status,
        "rejected"
      );

      assert.equal(result.reason.name, "ApiError");
      assert.equal(result.reason.code, "SERVER_ERROR");
      assert.equal(result.reason.outcomeUnknown, false);
      assert.doesNotMatch(result.reason.message, /Service unavailable/);
    }
  }
);

// ============================================================
// TEST 12: OLD REQUEST CLEANUP SAFETY
// ============================================================

test(
  "Old requests cannot remove newer registry entries",
  async (t) => {
    let getCount = 0;
    let releaseOld;
    let releaseNew;

    const oldGate = new Promise((resolve) => {
      releaseOld = resolve;
    });

    const newGate = new Promise((resolve) => {
      releaseNew = resolve;
    });

    mockFetch(t, async (url, options = {}) => {
      if (options.method === "POST") {
        return createResponse({
          success: true,
        });
      }

      getCount += 1;

      const currentCount = getCount;

      if (currentCount === 1) {
        await oldGate;
      } else {
        await newGate;
      }

      return createResponse({
        count: currentCount,
      });
    });

    const oldRequest = api.alertStats();

    let newRequest;
    let sharedRequest;

    try {
      await api.acknowledgeAlert(1);

      newRequest = api.alertStats();

      releaseOld();

      await oldRequest;

      sharedRequest = api.alertStats();

      assert.equal(getCount, 2);

      releaseNew();

      const [newResult, sharedResult] =
        await Promise.all([
          newRequest,
          sharedRequest,
        ]);

      assert.deepEqual(newResult, {
        count: 2,
      });

      assert.deepEqual(sharedResult, {
        count: 2,
      });

      assert.equal(getCount, 2);
    } finally {
      releaseOld();
      releaseNew();

      await Promise.allSettled([
        oldRequest,
        newRequest,
        sharedRequest,
      ]);
    }
  }
);

