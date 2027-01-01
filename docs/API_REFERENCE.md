# API Reference

The backend exposes FastAPI endpoints. Browser requests normally use
the same-origin `/api` prefix, which the proxy removes.

Consult the running application's OpenAPI schema for exact request and
response definitions.

## General and authentication

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/` | API root |
| GET | `/health` | Health check |
| POST | `/auth/login` | Authenticate |
| GET | `/auth/me` | Current authenticated user |
| POST | `/auth/logout` | End the session |

## Log analysis

| Method | Endpoint | Purpose |
|---|---|---|
| POST | `/logs/upload` | Legacy log upload |
| POST | `/logs/analyze` | Analyze supported security logs |

Uploads use multipart form data. The file field is `file`.

## Alerts

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/alerts` | List and filter alerts |
| GET | `/alerts/stats` | Alert statistics |
| GET | `/alerts/{alert_id}` | Alert details |
| POST | `/alerts/{alert_id}/acknowledge` | Acknowledge |
| POST | `/alerts/{alert_id}/resolve` | Resolve |

Alert listing supports severity, source IP, status and pagination filters.

## Incidents

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/incidents` | List incidents |
| GET | `/incidents/{incident_id}` | Incident details |
| PATCH | `/incidents/{incident_id}/status` | Update incident status |

Supported lifecycle:

- OPEN to INVESTIGATING
- INVESTIGATING to OPEN or RESOLVED
- RESOLVED is terminal

A direct OPEN to RESOLVED transition is rejected.

## Machine learning

| Method | Endpoint | Purpose |
|---|---|---|
| POST | `/ml-detection/analyze` | Analyze authentication CSV |
| GET | `/ml-alerts` | List ML alerts |
| GET | `/ml-alerts/stats` | ML statistics |
| GET | `/ml-alerts/{alert_id}` | ML alert details |

## Security audit

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/audit/events` | Retrieve authorized security audit events |

Audit access requires the appropriate permission.

## Authentication and request protection

Protected endpoints require an authenticated session and applicable
permissions. State-changing protected requests require CSRF validation.

The browser client uses the session cookie and the `X-CSRF-Token`
request header where required.

Common response categories include 400, 401, 403, 404, 422, 429, 500
and 503. Exact responses depend on the endpoint and failure condition.

Database exception details are not intended to be exposed to clients.
