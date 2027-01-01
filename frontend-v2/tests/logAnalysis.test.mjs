// BEGIN LEGACY AUTHENTICATED TEST ENVIRONMENT
// Synthetic CSRF token for mocked HTTP requests only.
// Never imported by production application code.

if (globalThis.document === undefined) {
  Object.defineProperty(globalThis, "document", {
    configurable: true,
    writable: true,
    value: {
      cookie: "soc_csrf=" + "A".repeat(43),
    },
  });
}

// END LEGACY AUTHENTICATED TEST ENVIRONMENT

import test from "node:test";
import assert from "node:assert/strict";

import { api } from "../src/api.js";

// ----------------------------------------------------------
// TEST HELPERS
// ----------------------------------------------------------

function mockFetch(t, handler) {
  const originalFetch = globalThis.fetch;

  globalThis.fetch = handler;

  t.after(() => {
    globalThis.fetch = originalFetch;
  });
}

function createFile(
  name = "security.log",
  content = "sample security event"
) {
  return new File(
    [content],
    name,
    {
      type: "text/plain",
    }
  );
}

function jsonResponse(data, status = 200) {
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

function textResponse(data, status = 200) {
  return new Response(data, {
    status,
    headers: {
      "Content-Type": "text/plain",
    },
  });
}

// ----------------------------------------------------------
// LOG-01: SUPPORTED FILE FORMATS
// ----------------------------------------------------------

test(
  "Log analysis accepts all four supported file formats",
  async (t) => {
    let requestCount = 0;

    mockFetch(t, async () => {
      requestCount += 1;

      return jsonResponse({
        alerts_found: 1,
      });
    });

    const formats = [
      ".log",
      ".txt",
      ".csv",
      ".json",
    ];

    for (const extension of formats) {
      const result = await api.analyzeLogFile(
        createFile(`security${extension}`)
      );

      assert.equal(result.alerts_found, 1);
    }

    assert.equal(requestCount, 4);
  }
);

// ----------------------------------------------------------
// LOG-02: CASE-INSENSITIVE EXTENSIONS
// ----------------------------------------------------------

test(
  "Log analysis accepts uppercase file extensions",
  async (t) => {
    mockFetch(t, async () =>
      jsonResponse({
        alerts_found: 0,
      })
    );

    const result = await api.analyzeLogFile(
      createFile("SECURITY.LOG")
    );

    assert.equal(result.alerts_found, 0);
  }
);

// ----------------------------------------------------------
// LOG-03: MISSING FILE
// ----------------------------------------------------------

test(
  "Missing log file is rejected before HTTP request",
  (t) => {
    let requestCount = 0;

    mockFetch(t, () => {
      requestCount += 1;
    });

    assert.throws(
      () => api.analyzeLogFile(null),
      /Please select a log file/
    );

    assert.equal(requestCount, 0);
  }
);

// ----------------------------------------------------------
// LOG-04: UNSUPPORTED EXTENSION
// ----------------------------------------------------------

test(
  "Unsupported log extension is rejected before HTTP request",
  (t) => {
    let requestCount = 0;

    mockFetch(t, () => {
      requestCount += 1;
    });

    assert.throws(
      () =>
        api.analyzeLogFile(
          createFile("security.exe")
        ),
      /Unsupported file type/
    );

    assert.equal(requestCount, 0);
  }
);

// ----------------------------------------------------------
// LOG-05: EMPTY FILE
// ----------------------------------------------------------

test(
  "Empty log file is rejected before HTTP request",
  (t) => {
    let requestCount = 0;

    mockFetch(t, () => {
      requestCount += 1;
    });

    assert.throws(
      () =>
        api.analyzeLogFile(
          createFile("security.log", "")
        ),
      /selected file is empty/
    );

    assert.equal(requestCount, 0);
  }
);

// ----------------------------------------------------------
// LOG-06: MULTIPART REQUEST CONTRACT
// ----------------------------------------------------------

test(
  "Log analysis sends the correct multipart POST request",
  async (t) => {
    mockFetch(t, async (url, options) => {
      assert.equal(
        url,
        "/api/logs/analyze"
      );

      assert.equal(
        options.method,
        "POST"
      );

      assert.ok(
        options.body instanceof FormData
      );

      const uploadedFile =
        options.body.get("file");

      assert.ok(uploadedFile);

      assert.equal(
        uploadedFile.name,
        "security.log"
      );

      assert.equal(
        await uploadedFile.text(),
        "sample security event"
      );

      assert.equal(
      new Headers(options.headers).has("Content-Type"),
      false
    );
    assert.equal(
      new Headers(options.headers).get("X-CSRF-Token"),
      "A".repeat(43)
    );

      return jsonResponse({
        alerts_found: 1,
      });
    });

    await api.analyzeLogFile(
      createFile()
    );
  }
);

// ----------------------------------------------------------
// LOG-07: JSON SUCCESS RESPONSE
// ----------------------------------------------------------

test(
  "Log analysis preserves JSON success responses",
  async (t) => {
    const expected = {
      filename: "security.log",
      alerts_found: 2,
      incidents_created: 1,
      alerts: [],
      incidents: [],
    };

    mockFetch(t, async () =>
      jsonResponse(expected)
    );

    const result = await api.analyzeLogFile(
      createFile()
    );

    assert.deepEqual(
      result,
      expected
    );
  }
);

// ----------------------------------------------------------
// LOG-08: TEXT SUCCESS RESPONSE
// ----------------------------------------------------------

test(
  "Log analysis preserves plain-text success responses",
  async (t) => {
    mockFetch(t, async () =>
      textResponse(
        "Log analysis completed successfully."
      )
    );

    const result = await api.analyzeLogFile(
      createFile()
    );

    assert.equal(
      result,
      "Log analysis completed successfully."
    );
  }
);

// ----------------------------------------------------------
// LOG-09: JSON ERROR RESPONSE
// ----------------------------------------------------------

test(
  "Log analysis sanitizes JSON error details",
  async (t) => {
    mockFetch(t, async () =>
      jsonResponse(
        {
          detail: "Log processing failed.",
        },
        500
      )
    );

    await assert.rejects(
      api.analyzeLogFile(createFile()),
      (error) => {
        assert.equal(error.name, "ApiError");
        assert.equal(error.code, "SERVER_ERROR");
        assert.equal(error.status, 500);
        assert.equal(error.retryable, false);
        assert.equal(error.outcomeUnknown, true);
        assert.doesNotMatch(error.message, /Log processing failed/);
        return true;
      }
    );
  }
);

// ----------------------------------------------------------
// LOG-10: TEXT ERROR RESPONSE
// ----------------------------------------------------------

test(
  "Log analysis sanitizes plain-text HTTP errors",
  async (t) => {
    mockFetch(t, async () =>
      textResponse(
        "Backend temporarily unavailable.",
        503
      )
    );

    await assert.rejects(
      api.analyzeLogFile(createFile()),
      (error) => {
        assert.equal(error.name, "ApiError");
        assert.equal(error.code, "SERVER_ERROR");
        assert.equal(error.status, 503);
        assert.equal(error.retryable, false);
        assert.equal(error.outcomeUnknown, true);
        assert.doesNotMatch(error.message, /Backend temporarily unavailable/);
        return true;
      }
    );
  }
);

// ----------------------------------------------------------
// LOG-11: STRUCTURED ERROR RESPONSE
// ----------------------------------------------------------

test(
  "Log analysis sanitizes structured validation errors",
  async (t) => {
    const detail = [
      {
        loc: ["body", "file"],
        msg: "Invalid file",
        type: "value_error",
      },
    ];

    mockFetch(t, async () =>
      jsonResponse(
        { detail },
        422
      )
    );

    await assert.rejects(
      api.analyzeLogFile(createFile()),
      (error) => {
        assert.equal(error.name, "ApiError");
        assert.equal(error.code, "VALIDATION_ERROR");
        assert.equal(error.status, 422);
        assert.equal(error.retryable, false);
        assert.equal(error.outcomeUnknown, false);
        assert.notEqual(error.message, JSON.stringify(detail));
        assert.doesNotMatch(error.message, /Invalid file/);

        return true;
      }
    );
  }
);

// ----------------------------------------------------------
// LOG-12: NETWORK FAILURE WITHOUT RETRY
// ----------------------------------------------------------

test(
  "Failed log upload is not automatically retried",
  async (t) => {
    let requestCount = 0;

    mockFetch(t, async () => {
      requestCount += 1;

      throw new TypeError(
        "Failed to fetch"
      );
    });

    await assert.rejects(
      api.analyzeLogFile(createFile()),
      { name: "ApiError", code: "NETWORK_ERROR", retryable: false, outcomeUnknown: true }
    );

    assert.equal(requestCount, 1);
  }
);

// ----------------------------------------------------------
// LOG-13: MUTATION DEDUPLICATION PROTECTION
// ----------------------------------------------------------

test(
  "Concurrent log uploads are never deduplicated",
  async (t) => {
    let requestCount = 0;

    mockFetch(t, async () => {
      requestCount += 1;

      return jsonResponse({
        alerts_found: 1,
      });
    });

    await Promise.all([
      api.analyzeLogFile(createFile()),
      api.analyzeLogFile(createFile()),
    ]);

    assert.equal(requestCount, 2);
  }
);

// ----------------------------------------------------------
// LOG-14: MUTATION INVALIDATION
// ----------------------------------------------------------

test(
  "Reads after log analysis do not reuse pre-mutation requests",
  async (t) => {
    let getCount = 0;
    let releaseOldRequest;

    mockFetch(t, async (url, options = {}) => {
      if (
        url === "/api/logs/analyze" &&
        options.method === "POST"
      ) {
        return jsonResponse({
          alerts_found: 2,
        });
      }

      if (url === "/api/alerts/stats") {
        getCount += 1;

        if (getCount === 1) {
          return new Promise((resolve) => {
            releaseOldRequest = resolve;
          });
        }

        return jsonResponse({
          total: 12,
        });
      }

      throw new Error(
        `Unexpected request: ${url}`
      );
    });

    const oldRead = api.alertStats();

    try {
      await api.analyzeLogFile(
        createFile()
      );

      const freshRead =
        await api.alertStats();

      assert.equal(getCount, 2);

      assert.equal(
        freshRead.total,
        12
      );
    } finally {
      releaseOldRequest?.(
        jsonResponse({
          total: 10,
        })
      );

      await oldRead;
    }
  }
);

// ----------------------------------------------------------
// LOG-15: RECOVERY AFTER FAILED MUTATION
// ----------------------------------------------------------

test(
  "Failed log analysis does not block subsequent shared GET requests",
  async (t) => {
    let getCount = 0;

    mockFetch(t, async (url) => {
      if (url === "/api/logs/analyze") {
        return jsonResponse(
          {
            detail: "Analysis failed.",
          },
          500
        );
      }

      if (url === "/api/alerts/stats") {
        getCount += 1;

        return jsonResponse({
          total: 10,
        });
      }

      throw new Error(
        `Unexpected request: ${url}`
      );
    });

    await assert.rejects(
      api.analyzeLogFile(createFile()),
      { name: "ApiError", code: "SERVER_ERROR", retryable: false, outcomeUnknown: true }
    );

    const results = await Promise.all([
      api.alertStats(),
      api.alertStats(),
      api.alertStats(),
    ]);

    assert.equal(getCount, 1);

    assert.deepEqual(
      results,
      [
        { total: 10 },
        { total: 10 },
        { total: 10 },
      ]
    );
  }
);