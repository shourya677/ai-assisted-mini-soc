# AI-Assisted Mini SOC

### Hybrid Security Monitoring, Threat Detection and Incident Management

AI-Assisted Mini SOC is a full-stack Security Operations Center application
that combines rule-based security log analysis with machine-learning-based
authentication anomaly detection.

The application helps security analysts identify suspicious activity,
investigate alerts, manage correlated incidents and review security audit
events through a centralized interface.

**Release target:** V1.0  
**Status:** Locally validated; public deployment pending.

## Features

- Security log ingestion in LOG, TXT, CSV and JSON formats.
- Rule-based detection of suspicious authentication activity.
- Isolation Forest authentication anomaly detection.
- Streaming-oriented processing of large log datasets.
- Alert filtering, inspection, acknowledgment and resolution.
- Incident correlation and controlled incident status transitions.
- Persistent ML alerts and processing-run tracking.
- SHA-256-based repeated ML upload identification.
- Preservation of successful ML results when replacement processing fails.
- Authenticated sessions and role-based access control.
- CSRF protection, login rate limiting and security audit logging.
- Responsive React dashboard with charts and operational statistics.

## How AI assists the SOC

The ML pipeline aggregates authentication activity into behavioral features
and applies a previously trained Isolation Forest model.

The model uses four selected features:

| Feature | Meaning |
|---|---|
| failure_ratio | Proportion of failed authentication attempts |
| failed_attempts | Number of failed authentication attempts |
| unique_destination_computers | Distinct destination computers |
| unique_authentication_types | Distinct authentication types |

Anomalous windows can generate persistent ML alerts for analyst review.
An anomaly is not automatically a confirmed security incident.

The model performs inference locally. No external generative AI service is
required for the implemented detection pipeline.

## Architecture

```mermaid
flowchart TD
    U[Security Analyst] --> F[React Dashboard]
    F --> A[FastAPI Backend]
    A --> S[Authentication and Security Controls]
    S --> R[Rule-based Detection]
    S --> M[Isolation Forest Pipeline]
    R --> I[Incident Correlation]
    R --> D[(SQLite)]
    M --> D
    I --> D
    S --> L[Security Audit Events]
    L --> D
    D --> A
```

## Technology Stack

| Layer | Technology |
|---|---|
| Frontend | React, Vite, Recharts, Lucide |
| Backend | Python, FastAPI, Uvicorn |
| Database | SQLite |
| Machine learning | scikit-learn, Isolation Forest |
| Data processing | NumPy, pandas, SciPy, PyArrow |
| Model serialization | joblib |
| Authentication | Server-side sessions, Argon2 |
| Testing | pytest, Node.js test runner |

## Project Structure

```text
ai-assisted-mini-soc/
  backend/
    api.py
    app/
    auth/
    database/
    log_ingestion/
    ml/
    security/
  frontend-v2/
    src/
    tests/
  docs/
  requirements.txt
  requirements-ml.txt
  README.md
  CHANGELOG.md
  SECURITY.md
```

## Getting Started

The validated development environment uses Python 3.13.15 and
Node.js 26.14.0.

Install the backend dependencies:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m pip install -r requirements-ml.txt
```

Configure a trusted local model:

```powershell
$env:SOC_ML_MODEL_PATH = "C:\path\to\trusted-model.joblib"
```

Complete database initialization and initial administrator provisioning
before attempting authenticated operation.

See [Installation](docs/INSTALLATION.md) for setup guidance.

Start the backend:

```powershell
.\.venv\Scripts\python.exe -m uvicorn backend.api:app --host 127.0.0.1 --port 8000
```

Start the frontend in a separate terminal:

```powershell
cd frontend-v2
npm.cmd ci
npm.cmd run dev
```

Frontend: http://localhost:5173

Backend health: http://127.0.0.1:8000/health

API documentation: http://127.0.0.1:8000/docs

## Verified Local Results

| Validation | Result |
|---|---:|
| Complete backend regression | 2,752 passed |
| Frontend regression | 654 passed |
| Targeted operational security regression | 337 passed |
| Responsive browser checks | 33 passed |
| Benchmark HTTP requests | 800/800 successful |
| Submitted benchmark records | 61,000 |
| Largest ingestion workload | 50,000 records |
| Peak submitted ingestion rate | 17,381.35 records/s |

These results come from separate local validation checkpoints.
Some test groups overlap. They are not a count of unique tests.
Performance measurements are not production SLA guarantees.

## Documentation

- [Architecture](docs/ARCHITECTURE.md)
- [Installation](docs/INSTALLATION.md)
- [API Reference](docs/API_REFERENCE.md)
- [Machine Learning](docs/ML_DETECTION.md)
- [Security Architecture](docs/SECURITY_ARCHITECTURE.md)
- [Testing and Benchmarks](docs/TESTING.md)
- [Deployment](docs/DEPLOYMENT.md)
- [User Guide](docs/USER_GUIDE.md)
- [Roadmap](docs/ROADMAP.md)
- [Security Policy](SECURITY.md)
- [Changelog](CHANGELOG.md)

## Limitations

- Public cloud deployment and production acceptance are pending.
- SQLite concurrency and production capacity require further evaluation.
- ML inference validation does not establish detection accuracy on
  arbitrary real-world datasets.
- The trained model is not included in the public source distribution.
- Continuous enterprise log collection and generative AI assistance
  are future development areas.
- Full accessibility compliance has not been established.

## License

A software license has not yet been selected. Public source availability
does not itself grant unrestricted redistribution rights.
