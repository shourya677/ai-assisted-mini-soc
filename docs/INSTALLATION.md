# Local Installation

## Validated environment

- Windows development workstation
- Python 3.13.15
- Node.js 26.14.0
- npm 11.21.3
- Git

## Clone

```powershell
git clone https://github.com/shourya677/ai-assisted-mini-soc.git
cd ai-assisted-mini-soc
```

The repository must contain the V1.0 source before these instructions
can reproduce the release.

## Backend dependencies

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m pip install -r requirements-ml.txt
.\.venv\Scripts\python.exe -m pip check
```

The ML dependency versions were captured from the validated environment.
A completely fresh installation still requires deployment verification.

## Development configuration

```powershell
$env:SOC_ENVIRONMENT = "development"
$env:SOC_TRUSTED_ORIGINS = "http://localhost:5173,http://127.0.0.1:5173"
$env:SOC_ML_MODEL_PATH = "C:\path\to\trusted-model.joblib"
```

Use a trusted compatible model. Do not load an untrusted joblib artifact.

The default SQLite database location is `backend/database/soc.db`.
Back up existing databases before schema initialization or migration.

The initial administrator must be provisioned using the application's
administrator provisioning service. A verified standalone provisioning
command will be included during deployment preparation.

Do not use a shared default administrator password.

## Backend startup

```powershell
.\.venv\Scripts\python.exe -m uvicorn backend.api:app --host 127.0.0.1 --port 8000
```

## Frontend startup

In a separate terminal:

```powershell
cd frontend-v2
npm.cmd ci
npm.cmd run dev
```

Open http://localhost:5173.

## Verification

- Backend health endpoint responds.
- Login page renders.
- A provisioned administrator can authenticate.
- Authorized dashboard requests succeed.
- A compatible synthetic authentication CSV can be analyzed.

## Troubleshooting

- ML HTTP 503: check model availability and compatibility.
- HTTP 401: authenticate or verify session validity.
- HTTP 403: check permissions, trusted origin and CSRF protection.
- HTTP 429: wait for the login rate-limit window.
- Frontend API errors: check the backend and Vite proxy.

Never disable authentication or CSRF controls to bypass setup problems.
