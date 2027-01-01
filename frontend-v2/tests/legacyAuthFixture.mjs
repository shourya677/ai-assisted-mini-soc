/*
 * Synthetic credentials for legacy API tests.
 *
 * Never imported by production application code.
 * Does not authenticate against the live backend.
 */

const TEST_CSRF_TOKEN = "A".repeat(43);

if (globalThis.document === undefined) {
    Object.defineProperty(
        globalThis,
        "document",
        {
            configurable: true,
            writable: true,
            value: {
                cookie: `soc_csrf=${TEST_CSRF_TOKEN}`,
            },
        },
    );
}
