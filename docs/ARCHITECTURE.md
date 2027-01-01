# System Architecture

## Overview

The system separates presentation, API handling, security controls,
log processing, ML inference and persistence.

```mermaid
flowchart LR
    B[Browser] --> P[Same-origin API proxy]
    P --> A[FastAPI]
    A --> AUTH[Session and permission validation]
    AUTH --> LOG[Log ingestion]
    AUTH --> ML[ML detection]
    AUTH --> AUDIT[Audit access]
    LOG --> RULE[Rule detection]
    RULE --> INC[Incident correlation]
    ML --> MODEL[Trusted Isolation Forest model]
    RULE --> DB[(SQLite)]
    INC --> DB
    ML --> DB
    AUDIT --> DB
```

## Backend components

- `backend/api.py`: main application and operational endpoints.
- `backend/auth/`: authentication, authorization and session controls.
- `backend/security/`: HTTP security and audit services.
- `backend/database/`: SQLite connection and schema management.
- `backend/log_ingestion/`: parsing, detection, repositories and correlation.
- `backend/ml/`: preprocessing, feature engineering, inference and persistence.

## Frontend

React components provide an overview dashboard, alert management,
incident management, ML detection and log analysis.

Vite proxies development requests from `/api` to the backend and removes
the `/api` prefix.

## Processing flow

1. Authenticate the user and validate permissions.
2. Validate the submitted file.
3. Parse and normalize supported events.
4. Apply rule-based detection or ML inference.
5. Persist generated results.
6. Return operational summaries for analyst review.

## Persistence and reliability

SQLite connections use foreign-key enforcement and a busy timeout.
Transaction scopes manage commit, rollback and connection cleanup.

Temporary event stores support streaming processing.
Model initialization is protected by a process-local lock.

The architecture is currently oriented toward a small SOC deployment.
Distributed processing and multi-instance database coordination have
not been validated.
