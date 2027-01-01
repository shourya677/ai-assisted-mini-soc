# Deployment Plan

## Status

Public deployment has not yet been completed.

Container definitions and hosting configuration will be implemented
and validated during the deployment phase.

## Proposed topology

```mermaid
flowchart LR
    U[Browser] --> HTTPS[HTTPS reverse proxy]
    HTTPS --> F[Built React frontend]
    HTTPS --> A[FastAPI application]
    A --> DB[(Persistent SQLite volume)]
    A --> ML[Trusted model artifact]
```

The reverse proxy should serve the frontend and forward `/api` requests
to the backend using the expected path rewriting behavior.

## Requirements

- Compatible Python and Node.js build environments.
- Complete backend and ML dependencies.
- Trusted model artifact.
- Persistent database storage.
- HTTPS and correctly configured trusted origins.
- Secure initial administrator provisioning.
- Deployment-specific upload and request limits.
- Database backup and restoration procedures.

## Deployment checklist

- [ ] Verify clean dependency installation.
- [ ] Build frontend production assets.
- [ ] Prepare and validate container definitions.
- [ ] Configure persistent storage.
- [ ] Provision a trusted model.
- [ ] Configure HTTPS and trusted proxy behavior.
- [ ] Initialize or migrate the deployment database safely.
- [ ] Provision administrator credentials securely.
- [ ] Verify authentication and authorization.
- [ ] Verify log and ML processing.
- [ ] Verify persistence after restart.
- [ ] Complete production security and acceptance testing.

Do not expose an unvalidated development server to the public internet.

SQLite deployment should initially use a controlled single-instance
architecture. Multi-instance operation requires separate validation.
