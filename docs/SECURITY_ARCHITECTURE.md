# Security Architecture

## Authentication and authorization

The backend uses password authentication, Argon2 password hashing,
server-side sessions and role-based permission enforcement.

Authentication and authorization are enforced at the backend rather
than relying solely on frontend visibility.

## HTTP security

Implemented controls include:

- Session cookies with production security attributes.
- CSRF validation for protected state-changing operations.
- Explicit trusted origins.
- Login rate limiting.
- Security response headers.
- Production HTTPS enforcement.
- Sanitized database exception responses.

The production configuration requires HTTPS.
A reverse proxy must preserve the application's security assumptions.

## Upload security

The application validates supported upload formats and handles malformed
or unsupported inputs. Upload limits and processing constraints must
also be enforced by the deployment infrastructure.

## Audit logging

Security audit events record controlled event types, severity,
timestamps, actor identifiers where available and HTTP status.

Audit access is permission-protected.

The audit system is not represented as an immutable or independently
tamper-resistant enterprise audit platform.

## Data protection

Do not publish:

- Production databases or SQLite sidecars.
- Uploaded security logs and private datasets.
- Environment files or credentials.
- Private keys.
- Safety backups.
- Trained models without redistribution approval.

## Validation

Authentication, authorization, CSRF, rate limiting, audit behavior,
TLS and representative HTTP database failure recovery were exercised
during local validation.

Production security must be revalidated after deployment.
