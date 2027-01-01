export const SESSION_COOKIE_NAME = "soc_session";
export const CSRF_COOKIE_NAME = "soc_csrf";
export const CSRF_HEADER_NAME = "X-CSRF-Token";

const SAFE_METHODS = new Set(["GET", "HEAD", "OPTIONS"]);

const TOKEN_PATTERN = /^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/;

export function isValidCsrfToken(token) {
  return (
    typeof token === "string" &&
    token.length === 43 &&
    TOKEN_PATTERN.test(token)
  );
}

export function readCsrfToken(
  cookieString = globalThis.document?.cookie ?? ""
) {
  if (typeof cookieString !== "string") {
    return null;
  }

  const matches = [];

  for (const entry of cookieString.split(";")) {
    const separator = entry.indexOf("=");

    if (separator < 0) {
      continue;
    }

    const name = entry.slice(0, separator).trim();

    if (name !== CSRF_COOKIE_NAME) {
      continue;
    }

    matches.push(entry.slice(separator + 1));
  }

  if (matches.length !== 1) {
    return null;
  }

  return isValidCsrfToken(matches[0])
    ? matches[0]
    : null;
}

export function requiresCsrfToken(method, endpoint) {
  if (typeof method !== "string" ||
      typeof endpoint !== "string") {
    throw new TypeError("Invalid request configuration.");
  }

  const normalizedMethod = method.toUpperCase();

  if (!/^[A-Z]{1,32}$/.test(normalizedMethod)) {
    throw new TypeError("Invalid HTTP method.");
  }

  const path = endpoint.split("?")[0].replace(/\/+$/, "");

  if (
    normalizedMethod === "POST" &&
    path === "/auth/login"
  ) {
    return false;
  }

  return !SAFE_METHODS.has(normalizedMethod);
}

export class MissingCsrfTokenError extends Error {
  constructor() {
    super("Session security verification is required.");
    this.name = "MissingCsrfTokenError";
  }
}

export function createCredentialOptions(
  endpoint,
  options = {},
  cookieString = globalThis.document?.cookie ?? ""
) {
  const method = (options.method ?? "GET").toUpperCase();
  const headers = new Headers(options.headers);

  // Never trust a caller-supplied CSRF credential.
  headers.delete(CSRF_HEADER_NAME);

  if (requiresCsrfToken(method, endpoint)) {
    const token = readCsrfToken(cookieString);

    if (!token) {
      throw new MissingCsrfTokenError();
    }

    headers.set(CSRF_HEADER_NAME, token);
  }

  return {
    ...options,
    method,
    headers,
    credentials: "same-origin",
  };
}
