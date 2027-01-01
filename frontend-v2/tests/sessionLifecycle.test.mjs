import test from "node:test";
import assert from "node:assert/strict";

import {
  createSessionLifecycle,
  isProtectedEndpoint,
  combineSessionSignal,
} from "../src/sessionLifecycle.js";

function createFixture() {
  let credential = "session-a";

  const lifecycle = createSessionLifecycle({
    readCredential: () => credential,
  });

  return {
    lifecycle,
    changeCredential(value) {
      credential = value;
    },
  };
}

test("initial session generation is zero", () => {
  const { lifecycle } = createFixture();

  assert.equal(lifecycle.getGeneration(), 0);
});

test("current snapshot is accepted", () => {
  const { lifecycle } = createFixture();

  assert.equal(
    lifecycle.isCurrent(lifecycle.capture()),
    true
  );
});

test("invalidation increments generation", () => {
  const { lifecycle } = createFixture();

  lifecycle.invalidate();

  assert.equal(lifecycle.getGeneration(), 1);
});

test("invalidation aborts previous session", () => {
  const { lifecycle } = createFixture();

  const snapshot = lifecycle.capture();

  lifecycle.invalidate();

  assert.equal(snapshot.signal.aborted, true);
  assert.equal(snapshot.signal.reason.name, "AbortError");
});

test("new session receives fresh signal", () => {
  const { lifecycle } = createFixture();

  const old = lifecycle.capture();

  lifecycle.invalidate();

  const current = lifecycle.capture();

  assert.notEqual(current.signal, old.signal);
  assert.equal(current.signal.aborted, false);
});

test("old snapshot rejected after invalidation", () => {
  const { lifecycle } = createFixture();

  const old = lifecycle.capture();

  lifecycle.invalidate();

  assert.equal(lifecycle.isCurrent(old), false);
});

test("new snapshot accepted after invalidation", () => {
  const { lifecycle } = createFixture();

  lifecycle.invalidate();

  assert.equal(
    lifecycle.isCurrent(lifecycle.capture()),
    true
  );
});

test("credential change invalidates old snapshot", () => {
  const fixture = createFixture();

  const snapshot = fixture.lifecycle.capture();

  fixture.changeCredential("session-b");

  assert.equal(
    fixture.lifecycle.isCurrent(snapshot),
    false
  );
});

test("removed credential invalidates old snapshot", () => {
  const fixture = createFixture();

  const snapshot = fixture.lifecycle.capture();

  fixture.changeCredential(null);

  assert.equal(
    fixture.lifecycle.isCurrent(snapshot),
    false
  );
});

test("assertCurrent rejects stale session", () => {
  const { lifecycle } = createFixture();

  const snapshot = lifecycle.capture();

  lifecycle.invalidate();

  assert.throws(
    () => lifecycle.assertCurrent(snapshot),
    (error) => error.name === "AbortError"
  );
});

test("assertCurrent accepts current session", () => {
  const { lifecycle } = createFixture();

  assert.doesNotThrow(
    () => lifecycle.assertCurrent(
      lifecycle.capture()
    )
  );
});

test("invalidation notifies subscribers", () => {
  const { lifecycle } = createFixture();

  const events = [];

  lifecycle.subscribe((event) => {
    events.push(event);
  });

  lifecycle.invalidate("expired");

  assert.deepEqual(events, [
    {
      generation: 1,
      reason: "expired",
    },
  ]);
});

test("unsubscribed listener is not notified", () => {
  const { lifecycle } = createFixture();

  let calls = 0;

  const unsubscribe = lifecycle.subscribe(() => {
    calls++;
  });

  unsubscribe();

  lifecycle.invalidate();

  assert.equal(calls, 0);
});

test("listener failure does not block invalidation", () => {
  const { lifecycle } = createFixture();

  let notified = false;

  lifecycle.subscribe(() => {
    throw new Error("Synthetic listener failure");
  });

  lifecycle.subscribe(() => {
    notified = true;
  });

  lifecycle.invalidate();

  assert.equal(notified, true);
  assert.equal(lifecycle.getGeneration(), 1);
});

test("multiple invalidations remain independent", () => {
  const { lifecycle } = createFixture();

  const first = lifecycle.capture();

  lifecycle.invalidate();

  const second = lifecycle.capture();

  lifecycle.invalidate();

  const third = lifecycle.capture();

  assert.equal(first.signal.aborted, true);
  assert.equal(second.signal.aborted, true);
  assert.equal(third.signal.aborted, false);
  assert.equal(third.generation, 2);
});

test("session snapshots are immutable", () => {
  const { lifecycle } = createFixture();

  assert.equal(
    Object.isFrozen(lifecycle.capture()),
    true
  );
});

test("public endpoints excluded from SOC guard", () => {
  for (const path of [
    "/",
    "/health",
    "/auth/login",
    "/auth/me",
    "/auth/logout",
  ]) {
    assert.equal(
      isProtectedEndpoint(path),
      false
    );
  }
});

test("SOC endpoints require session isolation", () => {
  for (const path of [
    "/alerts",
    "/alerts/stats",
    "/alerts/1/acknowledge",
    "/incidents",
    "/incidents/1/status",
    "/logs/analyze",
    "/ml-alerts",
    "/ml-detection/analyze",
  ]) {
    assert.equal(
      isProtectedEndpoint(path),
      true
    );
  }
});

test("endpoint classification handles query strings", () => {
  assert.equal(
    isProtectedEndpoint("/alerts?limit=10"),
    true
  );

  assert.equal(
    isProtectedEndpoint("/health?check=1"),
    false
  );
});

test("endpoint classification handles trailing slash", () => {
  assert.equal(
    isProtectedEndpoint("/auth/login/"),
    false
  );
});

test("combined signal respects caller cancellation", () => {
  const session = new AbortController();
  const caller = new AbortController();

  const combined = combineSessionSignal(
    session.signal,
    caller.signal
  );

  caller.abort();

  assert.equal(combined.aborted, true);
  assert.equal(session.signal.aborted, false);
});

test("combined signal respects session cancellation", () => {
  const session = new AbortController();
  const caller = new AbortController();

  const combined = combineSessionSignal(
    session.signal,
    caller.signal
  );

  session.abort();

  assert.equal(combined.aborted, true);
  assert.equal(caller.signal.aborted, false);
});

test("missing caller signal preserves session signal", () => {
  const session = new AbortController();

  assert.equal(
    combineSessionSignal(session.signal),
    session.signal
  );
});

test("already aborted caller remains aborted", () => {
  const session = new AbortController();
  const caller = new AbortController();

  caller.abort();

  const combined = combineSessionSignal(
    session.signal,
    caller.signal
  );

  assert.equal(combined.aborted, true);
});
