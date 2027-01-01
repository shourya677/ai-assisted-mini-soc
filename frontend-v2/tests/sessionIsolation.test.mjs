import test, {
    beforeEach,
    afterEach,
} from "node:test";

import assert from "node:assert/strict";

import { api } from "../src/api.js";

import {
    sessionLifecycle,
} from "../src/sessionLifecycle.js";

const TOKEN_A = "A".repeat(43);
const TOKEN_B = "B".repeat(42) + "A";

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
        "document",
    );

let cookie;
let calls;
let events;
let unsubscribe;

function setCredential(token) {
    cookie = token
        ? `soc_csrf=${token}`
        : "";
}

function json(data, status = 200) {
    return new Response(
        JSON.stringify(data),
        {
            status,
            headers: {
                "Content-Type": "application/json",
            },
        },
    );
}

function deferred() {
    let resolve;
    let reject;

    const promise = new Promise((res, rej) => {
        resolve = res;
        reject = rej;
    });

    return {
        promise,
        resolve,
        reject,
    };
}

async function waitUntil(predicate) {
    for (let index = 0; index < 200; index++) {
        if (predicate()) {
            return;
        }

        await new Promise((resolve) => {
            setTimeout(resolve, 5);
        });
    }

    assert.fail("Expected request was not started.");
}

function mockFetch(handler) {
    globalThis.fetch = async (url, options) => {
        const call = {
            url: String(url),
            options,
        };

        calls.push(call);

        return handler(call);
    };
}

function isAbort(error) {
    return error?.name === "AbortError";
}

beforeEach(() => {
    cookie = "";
    calls = [];
    events = [];

    Object.defineProperty(
        globalThis,
        "document",
        {
            configurable: true,
            value: {
                get cookie() {
                    return cookie;
                },
            },
        },
    );

    setCredential(TOKEN_A);

    sessionLifecycle.invalidate("test_setup");

    unsubscribe = sessionLifecycle.subscribe(
        (event) => events.push(event),
    );

    globalThis.fetch = async () => {
        assert.fail("Unexpected unmocked fetch.");
    };
});

afterEach(() => {
    unsubscribe?.();

    sessionLifecycle.invalidate("test_cleanup");

    globalThis.fetch = originalFetch;

    if (originalDocument) {
        Object.defineProperty(
            globalThis,
            "document",
            originalDocument,
        );
    } else {
        delete globalThis.document;
    }
});

test("01: Protected GET succeeds in current session", async () => {
    mockFetch(() => json([{ id: 1 }]));

    const result = await api.alerts();

    assert.deepEqual(result, [{ id: 1 }]);
    assert.equal(calls.length, 1);
});

test("02: Identical protected GETs share one request", async () => {
    const pending = deferred();

    mockFetch(() => pending.promise);

    const first = api.alerts();
    const second = api.alerts();

    await waitUntil(() => calls.length === 1);

    pending.resolve(json([{ id: 2 }]));

    assert.deepEqual(
        await Promise.all([first, second]),
        [[{ id: 2 }], [{ id: 2 }]],
    );

    assert.equal(calls.length, 1);
});

test("03: Completed protected GET is not permanently cached", async () => {
    mockFetch(() => json({ count: calls.length }));

    const first = await api.alertStats();
    const second = await api.alertStats();

    assert.equal(first.count, 1);
    assert.equal(second.count, 2);
    assert.equal(calls.length, 2);
});

test("04: Session invalidation cancels pending protected GET", async () => {
    const pending = deferred();

    mockFetch(() => pending.promise);

    const request = api.alerts();

    const rejected = assert.rejects(
        request,
        isAbort,
    );

    await waitUntil(() => calls.length === 1);

    sessionLifecycle.invalidate("logout_started");

    assert.equal(
        calls[0].options.signal.aborted,
        true,
    );

    pending.resolve(json([{ id: 3 }]));

    await rejected;
});

test("05: Session invalidation cancels all shared subscribers", async () => {
    const pending = deferred();

    mockFetch(() => pending.promise);

    const first = assert.rejects(
        api.alerts(),
        isAbort,
    );

    const second = assert.rejects(
        api.alerts(),
        isAbort,
    );

    await waitUntil(() => calls.length === 1);

    sessionLifecycle.invalidate("session_expired");

    pending.resolve(json([]));

    await Promise.all([first, second]);

    assert.equal(calls.length, 1);
});

test("06: Current protected 401 invalidates authentication", async () => {
    mockFetch(() => json(
        { detail: "Authentication required." },
        401,
    ));

    await assert.rejects(
        api.alerts(),
        (error) => error.status === 401,
    );

    assert.ok(
        events.some(
            (event) => event.reason === "session_expired",
        ),
    );

    assert.equal(calls.length, 1);
});

test("07: Protected 403 does not expire valid session", async () => {
    mockFetch(() => json(
        { detail: "Forbidden." },
        403,
    ));

    await assert.rejects(
        api.alerts(),
        (error) => error.status === 403,
    );

    assert.equal(
        events.some(
            (event) => event.reason === "session_expired",
        ),
        false,
    );
});

test("08: Changed credential rejects delayed old response", async () => {
    const pending = deferred();

    mockFetch(() => pending.promise);

    const rejected = assert.rejects(
        api.alerts(),
        isAbort,
    );

    await waitUntil(() => calls.length === 1);

    setCredential(TOKEN_B);

    pending.resolve(json([{ id: 999 }]));

    await rejected;
});

test("09: New session does not reuse previous pending GET", async () => {
    const oldResponse = deferred();
    const newResponse = deferred();

    mockFetch(() => {
        return calls.length === 1
            ? oldResponse.promise
            : newResponse.promise;
    });

    const oldRequest = assert.rejects(
        api.alerts(),
        isAbort,
    );

    await waitUntil(() => calls.length === 1);

    setCredential(TOKEN_B);

    sessionLifecycle.invalidate("login_completed");

    const newRequest = api.alerts();

    await waitUntil(() => calls.length === 2);

    oldResponse.resolve(json([{ id: 100 }]));
    newResponse.resolve(json([{ id: 200 }]));

    await oldRequest;

    assert.deepEqual(
        await newRequest,
        [{ id: 200 }],
    );
});

test("10: Old-session 401 cannot expire new session", async () => {
    const pending = deferred();

    mockFetch(() => {
        if (calls.length === 1) {
            return pending.promise;
        }

        return json([{ id: 300 }]);
    });

    const oldRequest = assert.rejects(
        api.alerts(),
        isAbort,
    );

    await waitUntil(() => calls.length === 1);

    setCredential(TOKEN_B);

    sessionLifecycle.invalidate("login_completed");

    const generation =
        sessionLifecycle.getGeneration();

    pending.resolve(json({}, 401));

    await oldRequest;

    assert.equal(
        sessionLifecycle.getGeneration(),
        generation,
    );

    assert.deepEqual(
        await api.alerts(),
        [{ id: 300 }],
    );
});

test("11: Caller cancellation does not cancel another subscriber", async () => {
    const pending = deferred();
    const controller = new AbortController();

    mockFetch(() => pending.promise);

    const cancelled = assert.rejects(
        api.alerts({ signal: controller.signal }),
        isAbort,
    );

    const remaining = api.alerts();

    await waitUntil(() => calls.length === 1);

    controller.abort();

    await cancelled;

    assert.equal(
        calls[0].options.signal.aborted,
        false,
    );

    pending.resolve(json([{ id: 400 }]));

    assert.deepEqual(
        await remaining,
        [{ id: 400 }],
    );

    assert.equal(calls.length, 1);
});

test("12: Cancelled protected request is not retried", async () => {
    const pending = deferred();

    mockFetch(() => pending.promise);

    const cancelled = assert.rejects(
        api.alerts(),
        isAbort,
    );

    await waitUntil(() => calls.length === 1);

    sessionLifecycle.invalidate("logout_started");

    pending.reject(new TypeError("Mock network failure"));

    await cancelled;

    assert.equal(calls.length, 1);
});

test("13: Successful login invalidates old protected requests", async () => {
    const pending = deferred();

    mockFetch(({ url }) => {
        if (url.endsWith("/auth/login")) {
            setCredential(TOKEN_B);

            return json({
                status: "authenticated",
                user: USER,
            });
        }

        return pending.promise;
    });

    const oldRequest = assert.rejects(
        api.alerts(),
        isAbort,
    );

    await waitUntil(() => calls.length === 1);

    await api.login(
        "testadmin",
        "synthetic-test-password",
    );

    pending.resolve(json([{ id: 500 }]));

    await oldRequest;

    assert.ok(
        events.some(
            (event) => event.reason === "login_started",
        ),
    );

    assert.ok(
        events.some(
            (event) => event.reason === "login_completed",
        ),
    );
});

test("14: Successful logout invalidates old protected requests", async () => {
    const pending = deferred();

    mockFetch(({ url }) => {
        if (url.endsWith("/auth/logout")) {
            setCredential(null);

            return json({
                status: "logged_out",
            });
        }

        return pending.promise;
    });

    const oldRequest = assert.rejects(
        api.alerts(),
        isAbort,
    );

    await waitUntil(() => calls.length === 1);

    await api.logout();

    pending.resolve(json([{ id: 600 }]));

    await oldRequest;

    assert.ok(
        events.some(
            (event) => event.reason === "logout_started",
        ),
    );

    assert.ok(
        events.some(
            (event) => event.reason === "logout_completed",
        ),
    );
});

test("15: Missing CSRF credential blocks protected mutation", async () => {
    setCredential(null);

    mockFetch(() => {
        assert.fail("Mutation should not reach fetch.");
    });

    await assert.rejects(
        api.acknowledgeAlert(1),
        (error) => error.status === 403,
    );

    assert.equal(calls.length, 0);
});

test("16: Public health request does not expire session on 401", async () => {
    mockFetch(() => json({}, 401));

    await assert.rejects(
        api.health(),
        (error) => error.status === 401,
    );

    assert.equal(
        events.some(
            (event) => event.reason === "session_expired",
        ),
        false,
    );
});
