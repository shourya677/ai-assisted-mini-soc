import test, { afterEach } from "node:test";
import assert from "node:assert/strict";

import { api } from "../src/api.js";

import {
  isValidCsrfToken,
  readCsrfToken,
  createCredentialOptions,
} from "../src/authCredentials.js";

const TOKEN = "A".repeat(43);

const USER = {
  user_id: 1,
  username: "testadmin",
  role: "ADMIN",
  expires_at: 2000000000,
};

const originalFetch = globalThis.fetch;

const originalDocument =
  Object.getOwnPropertyDescriptor(
    globalThis,
    "document"
  );

function setCookie(cookie = "") {
  Object.defineProperty(globalThis, "document", {
    configurable: true,
    value: { cookie },
  });
}

function authenticatedCookie() {
  setCookie(`soc_csrf=${TOKEN}`);
}

function mockFetch(body, status = 200) {
  const calls = [];

  globalThis.fetch = async (url, options) => {
    calls.push({ url, options });

    return new Response(JSON.stringify(body), {
      status,
      headers: {
        "Content-Type": "application/json",
      },
    });
  };

  return calls;
}

afterEach(() => {
  globalThis.fetch = originalFetch;

  if (originalDocument) {
    Object.defineProperty(
      globalThis,
      "document",
      originalDocument
    );
  } else {
    delete globalThis.document;
  }
});

// ============================================================
// CSRF CREDENTIAL VALIDATION
// ============================================================

test("canonical CSRF token accepted", () => {
  assert.equal(isValidCsrfToken(TOKEN), true);
});

test("trailing newline rejected", () => {
  assert.equal(
    isValidCsrfToken(TOKEN + "\n"),
    false
  );
});

test("noncanonical token rejected", () => {
  assert.equal(
    isValidCsrfToken("A".repeat(42) + "B"),
    false
  );
});

test("duplicate CSRF cookies rejected", () => {
  assert.equal(
    readCsrfToken(
      `soc_csrf=${TOKEN}; soc_csrf=${TOKEN}`
    ),
    null
  );
});

// ============================================================
// LOGIN
// ============================================================

test("login sends JSON without CSRF", async () => {
  setCookie("");

  const calls = mockFetch({
    status: "authenticated",
    user: USER,
  });

  const result = await api.login(
    "testadmin",
    "SyntheticTestPassword123!"
  );

  assert.deepEqual(result, USER);
  assert.equal(calls.length, 1);

  const { url, options } = calls[0];

  assert.equal(url, "/api/auth/login");
  assert.equal(options.method, "POST");
  assert.equal(options.credentials, "same-origin");

  assert.equal(
    options.headers.get("Content-Type"),
    "application/json"
  );

  assert.equal(
    options.headers.has("X-CSRF-Token"),
    false
  );

  assert.deepEqual(JSON.parse(options.body), {
    username: "testadmin",
    password: "SyntheticTestPassword123!",
  });
});

test("login ignores existing CSRF cookie", async () => {
  authenticatedCookie();

  const calls = mockFetch({
    status: "authenticated",
    user: USER,
  });

  await api.login(
    "testadmin",
    "SyntheticPassword!"
  );

  assert.equal(
    calls[0].options.headers.has("X-CSRF-Token"),
    false
  );
});

test("invalid credentials return 401", async () => {
  setCookie("");

  const calls = mockFetch({
    detail: "Invalid username or password.",
  }, 401);

  await assert.rejects(
    api.login("testadmin", "WrongPassword"),
    (error) => error.status === 401
  );

  assert.equal(calls.length, 1);
});

test("login failure is not retried", async () => {
  setCookie("");

  const calls = mockFetch({}, 503);

  await assert.rejects(
    api.login("testadmin", "SyntheticPassword!")
  );

  assert.equal(calls.length, 1);
});

test("invalid login response rejected", async () => {
  setCookie("");

  mockFetch({
    status: "authenticated",
    user: null,
  });

  await assert.rejects(
    api.login("testadmin", "SyntheticPassword!")
  );
});

test("unexpected login status rejected", async () => {
  mockFetch({
    status: "unexpected",
    user: USER,
  });

  await assert.rejects(
    api.login("testadmin", "SyntheticPassword!")
  );
});

// ============================================================
// SESSION RESTORATION
// ============================================================

test("current user restores identity", async () => {
  authenticatedCookie();

  const calls = mockFetch(USER);

  assert.deepEqual(
    await api.currentUser(),
    USER
  );

  assert.equal(calls[0].url, "/api/auth/me");
  assert.equal(calls[0].options.method, "GET");

  assert.equal(
    calls[0].options.credentials,
    "same-origin"
  );

  assert.equal(
    calls[0].options.headers.has("X-CSRF-Token"),
    false
  );
});

test("expired session returns 401", async () => {
  const calls = mockFetch({}, 401);

  await assert.rejects(
    api.currentUser(),
    (error) => error.status === 401
  );

  assert.equal(calls.length, 1);
});

test("invalid role rejected", async () => {
  mockFetch({
    ...USER,
    role: "UNKNOWN",
  });

  await assert.rejects(api.currentUser());
});

test("invalid user identifier rejected", async () => {
  mockFetch({
    ...USER,
    user_id: 0,
  });

  await assert.rejects(api.currentUser());
});

test("unexpected identity fields discarded", async () => {
  mockFetch({
    ...USER,
    internal_field: "not-public",
  });

  assert.deepEqual(
    await api.currentUser(),
    USER
  );
});

test("invalid session expiry rejected", async () => {
  mockFetch({
    ...USER,
    expires_at: "invalid",
  });

  await assert.rejects(api.currentUser());
});

test("invalid username rejected", async () => {
  mockFetch({
    ...USER,
    username: "invalid user",
  });

  await assert.rejects(api.currentUser());
});

test("username with trailing newline rejected", async () => {
  mockFetch({
    ...USER,
    username: "testadmin\n",
  });

  await assert.rejects(api.currentUser());
});

// ============================================================
// LOGOUT
// ============================================================

test("logout sends CSRF header", async () => {
  authenticatedCookie();

  const calls = mockFetch({
    status: "logged_out",
  });

  assert.deepEqual(
    await api.logout(),
    { status: "logged_out" }
  );

  assert.equal(calls[0].url, "/api/auth/logout");
  assert.equal(calls[0].options.method, "POST");

  assert.equal(
    calls[0].options.headers.get("X-CSRF-Token"),
    TOKEN
  );
});

test("logout without CSRF blocked locally", async () => {
  setCookie("");

  const calls = mockFetch({});

  await assert.rejects(
    api.logout(),
    (error) => error.status === 403
  );

  assert.equal(calls.length, 0);
});

test("logout failure is not retried", async () => {
  authenticatedCookie();

  const calls = mockFetch({}, 503);

  await assert.rejects(api.logout());

  assert.equal(calls.length, 1);
});

test("invalid logout response rejected", async () => {
  authenticatedCookie();

  mockFetch({
    status: "unexpected",
  });

  await assert.rejects(api.logout());
});

// ============================================================
// EXISTING SOC API INTEGRATION
// ============================================================

test("alert acknowledgement receives CSRF", async () => {
  authenticatedCookie();

  const calls = mockFetch({
    alert_id: 1,
    status: "ACKNOWLEDGED",
  });

  await api.acknowledgeAlert(1);

  assert.equal(
    calls[0].options.headers.get("X-CSRF-Token"),
    TOKEN
  );
});

test("alert resolution receives CSRF", async () => {
  authenticatedCookie();

  const calls = mockFetch({
    alert_id: 1,
    status: "RESOLVED",
  });

  await api.resolveAlert(1);

  assert.equal(
    calls[0].options.headers.get("X-CSRF-Token"),
    TOKEN
  );
});

test("incident update preserves JSON and CSRF", async () => {
  authenticatedCookie();

  const calls = mockFetch({
    message: "Updated",
  });

  await api.updateIncidentStatus(1, "RESOLVED");

  const options = calls[0].options;

  assert.equal(options.method, "PATCH");

  assert.equal(
    options.headers.get("X-CSRF-Token"),
    TOKEN
  );

  assert.equal(
    options.headers.get("Content-Type"),
    "application/json"
  );

  assert.deepEqual(JSON.parse(options.body), {
    status: "RESOLVED",
  });
});

test("log upload preserves multipart body", async () => {
  authenticatedCookie();

  const calls = mockFetch({
    alerts_found: 0,
  });

  const file = new File(
    ["LOGIN_FAILED user=admin ip=192.168.1.10"],
    "sample.log"
  );

  await api.analyzeLogFile(file);

  const options = calls[0].options;

  assert.ok(options.body instanceof FormData);

  assert.equal(
    options.headers.has("Content-Type"),
    false
  );

  assert.equal(
    options.headers.get("X-CSRF-Token"),
    TOKEN
  );
});

test("protected mutation without CSRF blocked", async () => {
  setCookie("");

  const calls = mockFetch({});

  await assert.rejects(
    api.acknowledgeAlert(1),
    (error) => error.status === 403
  );

  assert.equal(calls.length, 0);
});

test("safe request strips caller CSRF header", () => {
  const options = createCredentialOptions(
    "/alerts",
    {
      headers: {
        "X-CSRF-Token": TOKEN,
      },
    },
    ""
  );

  assert.equal(
    options.headers.has("X-CSRF-Token"),
    false
  );
});

test("aborted login does not send credentials", async () => {
  const controller = new AbortController();

  controller.abort();

  const calls = mockFetch({});

  await assert.rejects(
    api.login(
      "testadmin",
      "SyntheticPassword!",
      { signal: controller.signal }
    ),
    (error) => error.name === "AbortError"
  );

  assert.equal(calls.length, 0);
});
