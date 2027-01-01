import hashlib
import os
import sqlite3
from contextlib import asynccontextmanager
from dataclasses import asdict
from pathlib import Path
import logging
from typing import Literal

from fastapi import FastAPI, File, HTTPException, Query, UploadFile
from backend.security.http_security import HttpSecurityMiddleware
from backend.security.audit_middleware import SecurityAuditMiddleware
from backend.security.audit_service import (
    AuditEvent,
    list_audit_events,
)
from fastapi import Request
from pydantic import BaseModel

from backend.database.connection import connection_scope
import backend.database.connection as database_connection

from backend.auth.startup_service import initialize_application
from backend.auth.http_config import DEVELOPMENT, TESTING

from backend.security.upload_policy import (
    UploadKind,
    UploadPolicyError,
)
from backend.security.upload_staging import stage_upload
from backend.security.upload_guard import UploadGuardMiddleware

_upload_logger = logging.getLogger(__name__)

from backend.log_ingestion.pipeline import process_log_file
from backend.log_ingestion.streaming_pipeline import (
    process_log_file_streaming,
)
from backend.log_ingestion.incident_manager import correlate_alerts

from backend.log_ingestion.alert_repository import (
    save_alerts,
    get_alert,
    list_alerts,
    update_alert_status,
    get_alert_stats as get_alert_stats_from_db,
)

from backend.log_ingestion.incident_repository import (
    load_incidents,
    append_new_incidents,
    update_incident_status_in_db,
)

from backend.ml.ml_alert_repository import (
    get_ml_alert,
    list_ml_alerts,
)

from backend.ml.ml_processing_run_repository import (
    create_processing_run,
    finalize_processing_run,
    fail_processing_run,
    ProcessingRunAlreadyActiveError,
)

from backend.ml.model import AuthenticationAnomalyDetector
from backend.ml.streaming_detection_pipeline import (
    run_ml_detection_streaming,
)


# ============================================================
# APPLICATION CONFIGURATION
# ============================================================

ML_ALERT_DB_PATH = os.getenv("ML_ALERT_DB_PATH")

@asynccontextmanager
async def lifespan(application: FastAPI):
    """Initialize required services before accepting requests."""

    startup_state = initialize_application(
        db_path=database_connection.DB_PATH,
    )

    if startup_state.http_config.environment in {
        DEVELOPMENT,
        TESTING,
    }:
        seed_sample_alerts()

    application.state.startup_state = startup_state

    try:
        yield
    finally:
        del application.state.startup_state


app = FastAPI(
    lifespan=lifespan,
    title="AI-Assisted Mini SOC",
    description=(
        "Automated Threat Detection and Incident "
        "Response Platform"
    ),
    version="1.0.0",
)

app.add_middleware(UploadGuardMiddleware)

app.add_middleware(HttpSecurityMiddleware)
app.add_middleware(SecurityAuditMiddleware)


# ============================================================
# PATHS AND UPLOAD CONFIGURATION
# ============================================================

UPLOAD_DIR = Path("backend/app/uploads")
UPLOAD_DIR.mkdir(parents=True, exist_ok=True)

SAMPLE_LOG_FILE = Path(
    "backend/log_ingestion/sample_security.log"
)

ALLOWED_EXTENSIONS = {
    ".log",
    ".txt",
    ".csv",
    ".json",
}

# Maximum individual upload size: 1 GiB
MAX_UPLOAD_BYTES = 1_073_741_824

# Read and write uploads in 1 MiB chunks
UPLOAD_CHUNK_SIZE = 1024 * 1024

# Temporary storage for staged uploads
STAGING_DIR = UPLOAD_DIR / ".staging"
STAGING_DIR.mkdir(parents=True, exist_ok=True)

DEFAULT_ML_MODEL_PATH = (
    r"D:\SOC_ML_Data\feature_ablation_results"
    r"\selected_feature_ablation_model.joblib"
)

ML_MODEL_PATH = Path(
    os.getenv(
        "SOC_ML_MODEL_PATH",
        DEFAULT_ML_MODEL_PATH,
    )
)

from threading import Lock as _MLInitializationLock

_ml_detector_lock = _MLInitializationLock()
_ml_detector = None

EXPECTED_ML_FEATURES = [
    "failure_ratio",
    "failed_attempts",
    "unique_destination_computers",
    "unique_authentication_types",
]


# ============================================================
# CHUNKED UPLOAD STAGING
# ============================================================

async def stage_upload_to_temp(
    file: UploadFile,
    kind: UploadKind,
):
    """Stage an upload using the centralized security policy."""

    try:
        return await stage_upload(
            upload=file,
            kind=kind,
            directory=STAGING_DIR,
        )

    except UploadPolicyError as error:
        raise HTTPException(
            status_code=error.status_code,
            detail=error.detail,
        ) from None


# ============================================================
# FILE HASHING
# ============================================================

async def cleanup_upload_resources(
    file: UploadFile,
    staged,
) -> None:
    """Attempt both cleanup operations independently."""

    try:
        await file.close()

    except Exception:
        _upload_logger.error(
            "Failed to close incoming upload."
        )

    finally:
        if staged is not None:
            try:
                staged.cleanup()

            except OSError:
                _upload_logger.error(
                    "Failed to remove staged upload."
                )


def calculate_file_sha256(
    file_path: str | Path,
    chunk_size: int = 1024 * 1024,
) -> str:
    """
    Calculate a file's SHA-256 hash without loading
    the complete file into memory.

    Identical file contents produce the same hash,
    regardless of filename.
    """

    digest = hashlib.sha256()

    with Path(file_path).open("rb") as source_file:
        while True:
            chunk = source_file.read(chunk_size)

            if not chunk:
                break

            digest.update(chunk)

    return digest.hexdigest()


# ============================================================
# DATABASE INITIALIZATION AND SAMPLE DATA
# ============================================================

def seed_sample_alerts() -> None:
    """Insert sample alerts only when the alerts table is empty."""

    with connection_scope() as connection:
        row = connection.execute(
            "SELECT COUNT(*) AS total FROM alerts"
        ).fetchone()

        if row["total"] > 0:
            return

    if not SAMPLE_LOG_FILE.exists():
        return

    sample_alerts = process_log_file(
        str(SAMPLE_LOG_FILE)
    )

    if sample_alerts:
        save_alerts(sample_alerts)




# ============================================================
# REQUEST SCHEMAS
# ============================================================

class IncidentStatusUpdate(BaseModel):
    status: Literal[
        "OPEN",
        "INVESTIGATING",
        "RESOLVED",
    ]


# ============================================================
# MACHINE LEARNING MODEL LOADER
# ============================================================

def get_ml_detector():
    """Load the selected trained Isolation Forest model once."""

    global _ml_detector

    with _ml_detector_lock:
        if _ml_detector is None:
            try:
                detector = AuthenticationAnomalyDetector.load(
                    str(ML_MODEL_PATH)
                )

            except FileNotFoundError as exc:
                raise HTTPException(
                    status_code=503,
                    detail=f"ML model file not found: {exc}",
                ) from exc

            except Exception as exc:
                raise HTTPException(
                    status_code=503,
                    detail=(
                        "ML model could not be loaded. "
                        f"Reason: {type(exc).__name__}"
                    ),
                ) from exc

            if not detector.is_trained:
                raise HTTPException(
                    status_code=503,
                    detail="The selected ML model is not trained.",
                )

            if detector.feature_columns != EXPECTED_ML_FEATURES:
                raise HTTPException(
                    status_code=503,
                    detail=(
                        "The loaded ML model does not contain "
                        "the expected four selected features."
                    ),
                )

            _ml_detector = detector

        return _ml_detector


# ============================================================
# GENERAL ENDPOINTS
# ============================================================

# SOC endpoint authentication and authorization
from fastapi import Depends as _soc_auth_depends
from backend.auth.permissions import Permission as _soc_permission
from backend.auth.rbac_dependencies import (
    require_permission as _soc_require_permission,
)

@app.get("/")
def root():
    return {
        "message": "AI-Assisted Mini SOC is running!",
        "status": "online",
    }


@app.get("/health")
def health_check():
    return {
        "status": "healthy",
        "service": "AI-Assisted Mini SOC API",
    }


# ============================================================
# RULE-BASED LOG UPLOAD
# ============================================================

@app.post(
    "/logs/upload",
    dependencies=[
        _soc_auth_depends(
            _soc_require_permission(
                _soc_permission.LOGS_UPLOAD
            )
        )
    ],
)
async def upload_log(file: UploadFile = File(...)):
    """Stream a .log upload, detect threats, and save alerts."""

    staged = None

    try:
        staged = await stage_upload_to_temp(
            file,
            UploadKind.LEGACY_LOG,
        )

        filename = staged.filename
        temp_path = staged.path

        alerts = process_log_file_streaming(temp_path)

        if alerts:
            save_alerts(alerts)

        return {
            "filename": filename,
            "count": len(alerts),
            "alerts": [
                {
                    "rule": alert.rule,
                    "source_ip": alert.source_ip,
                    "attempts": alert.attempts,
                    "severity": alert.severity,
                    "message": alert.message,
                }
                for alert in alerts
            ],
        }

    except HTTPException:
        raise

    except (OSError, ValueError, sqlite3.Error) as error:
        raise HTTPException(
            status_code=500,
            detail="Failed to process log file.",
        ) from error

    finally:
        await cleanup_upload_resources(
            file,
            staged,
        )


# ============================================================
# MULTI-FORMAT LOG ANALYSIS WITH INCIDENT PERSISTENCE
# ============================================================

@app.post(
    "/logs/analyze",
    dependencies=[
        _soc_auth_depends(
            _soc_require_permission(
                _soc_permission.LOGS_ANALYZE
            )
        )
    ],
)
async def analyze_log(file: UploadFile = File(...)):
    """Stream supported log formats and create incidents."""

    staged = None

    try:
        staged = await stage_upload_to_temp(
            file,
            UploadKind.LOG_ANALYSIS,
        )

        filename = staged.filename
        temp_path = staged.path

        alerts = process_log_file_streaming(temp_path)
        incidents = correlate_alerts(alerts)

        if incidents:
            append_new_incidents(incidents)

        elif alerts:
            save_alerts(alerts)

        return {
            "filename": Path(filename).name,
            "alerts_found": len(alerts),
            "incidents_created": len(incidents),
            "alerts": [
                asdict(alert)
                for alert in alerts
            ],
            "incidents": [
                asdict(incident)
                for incident in incidents
            ],
        }

    except HTTPException:
        raise

    except (OSError, ValueError, sqlite3.Error) as error:
        raise HTTPException(
            status_code=500,
            detail="Log analysis failed.",
        ) from error

    finally:
        await cleanup_upload_resources(
            file,
            staged,
        )


# ============================================================
# STREAMING MACHINE LEARNING DETECTION
# ============================================================

@app.post(
    "/ml-detection/analyze",
    dependencies=[
        _soc_auth_depends(
            _soc_require_permission(
                _soc_permission.ML_ANALYZE
            )
        )
    ],
)
async def analyze_ml_detection(
    file: UploadFile = File(...),
):
    """
    Stream a large authentication CSV into the ML pipeline.

    Every upload is processed, including an exact re-upload of
    a previously analyzed file.

    On successful completion:
        - Previous alerts from the same file are replaced.
        - New alerts are associated with the new processing run.

    If processing fails:
        - Partial alerts from the failed run are removed.
        - Previous successful alerts are retained.
    """

    staged = None
    processing_run_id = None

    try:
        # ----------------------------------------------------
        # STEP 1: Stage uploaded CSV on disk
        # ----------------------------------------------------

        staged = await stage_upload_to_temp(
            file,
            UploadKind.ML_DATASET,
        )

        filename = staged.filename
        temp_path = staged.path

        # ----------------------------------------------------
        # STEP 2: Calculate file SHA-256 hash
        # ----------------------------------------------------

        file_hash = staged.sha256

        # ----------------------------------------------------
        # STEP 3: Load trained Isolation Forest model
        # ----------------------------------------------------

        detector = get_ml_detector()

        # ----------------------------------------------------
        # STEP 4: Create a new processing run
        # ----------------------------------------------------

        processing_run_id = create_processing_run(
            file_hash=file_hash,
            filename=Path(filename).name,
            db_path=ML_ALERT_DB_PATH,
        )

        # ----------------------------------------------------
        # STEP 5: Run streaming ML detection
        # ----------------------------------------------------

        result = run_ml_detection_streaming(
            csv_path=temp_path,
            detector=detector,
            chunk_size=50_000,
            prediction_batch_size=5_000,
            db_path=ML_ALERT_DB_PATH,
            processing_run_id=processing_run_id,
        )

        # ----------------------------------------------------
        # STEP 6: Finalize processing run
        # ----------------------------------------------------
        # This operation replaces previous successful alerts
        # for the same file only after the new run succeeds.

        finalize_processing_run(
            run_id=processing_run_id,
            summary=result,
            db_path=ML_ALERT_DB_PATH,
        )

        # ----------------------------------------------------
        # STEP 7: Return analysis result
        # ----------------------------------------------------

        return {
            "filename": Path(filename).name,
            "status": "success",
            "model": "Isolation Forest",
            "features_used": detector.feature_columns,
            "records_processed": result["records_processed"],
            "windows_analyzed": result["total_windows"],
            "anomalies_detected": result["anomaly_count"],
            "alerts_saved": result["alerts_saved"],
        }

    except Exception as exc:

        # ----------------------------------------------------
        # STEP 8: Clean up failed processing run
        # ----------------------------------------------------
        # This does not remove alerts belonging to previous
        # completed runs.

        if processing_run_id is not None:
            try:
                fail_processing_run(
                    processing_run_id,
                    db_path=ML_ALERT_DB_PATH,
                )

            except Exception as cleanup_error:
                raise HTTPException(
                    status_code=500,
                    detail="ML processing and run cleanup failed.",
                ) from exc

        # ----------------------------------------------------
        # STEP 9: Handle specific errors
        # ----------------------------------------------------

        if isinstance(exc, HTTPException):
            raise

        if isinstance(exc, ProcessingRunAlreadyActiveError):
            raise HTTPException(
                status_code=409,
                detail=(
                    "This exact CSV file is already being "
                    "processed. Please wait for that upload "
                    "to finish."
                ),
            ) from exc

        if isinstance(exc, (ValueError, TypeError)):
            raise HTTPException(
                status_code=400,
                detail="ML analysis failed. Invalid input or model configuration.",
            ) from exc

        if isinstance(exc, FileNotFoundError):
            raise HTTPException(
                status_code=503,
                detail="ML model or input file is unavailable.",
            ) from exc

        if isinstance(exc, (OSError, sqlite3.Error)):
            raise HTTPException(
                status_code=500,
                detail="ML processing or database error.",
            ) from exc

        raise HTTPException(
            status_code=500,
            detail="Unexpected ML detection error.",
        ) from exc

    finally:
        await cleanup_upload_resources(
            file,
            staged,
        )


# ============================================================
# ALERT ENDPOINTS
# ============================================================

@app.get(
    "/alerts",
    dependencies=[
        _soc_auth_depends(
            _soc_require_permission(
                _soc_permission.ALERTS_READ
            )
        )
    ],
)
def get_alerts(
    severity: str | None = Query(default=None),
    source_ip: str | None = Query(default=None),
    status: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
):
    """Retrieve alerts with optional filters and pagination."""

    try:
        alerts = list_alerts(
            severity=severity,
            source_ip=source_ip,
            status=status,
            limit=limit,
            offset=offset,
        )

        return {
            "count": len(alerts),
            "alerts": alerts,
        }

    except ValueError as error:
        raise HTTPException(
            status_code=400,
            detail=str(error),
        ) from error

    except sqlite3.Error as error:
        raise HTTPException(
            status_code=500,
            detail="Could not retrieve alerts.",
        ) from error


@app.get(
    "/alerts/stats",
    dependencies=[
        _soc_auth_depends(
            _soc_require_permission(
                _soc_permission.ALERTS_READ
            )
        )
    ],
)
def get_alert_stats():
    """Return alert statistics calculated from SQLite."""

    try:
        return get_alert_stats_from_db()

    except sqlite3.Error as error:
        raise HTTPException(
            status_code=500,
            detail="Could not retrieve alert statistics.",
        ) from error


@app.get(
    "/alerts/{alert_id}",
    dependencies=[
        _soc_auth_depends(
            _soc_require_permission(
                _soc_permission.ALERTS_READ
            )
        )
    ],
)
def get_alert_by_id(alert_id: int):
    """Retrieve one alert using its database ID."""

    try:
        alert = get_alert(alert_id)

        if alert is None:
            raise HTTPException(
                status_code=404,
                detail=f"Alert with ID {alert_id} not found",
            )

        return alert

    except sqlite3.Error as error:
        raise HTTPException(
            status_code=500,
            detail="Could not retrieve alert.",
        ) from error


@app.post(
    "/alerts/{alert_id}/acknowledge",
    dependencies=[
        _soc_auth_depends(
            _soc_require_permission(
                _soc_permission.ALERTS_ACKNOWLEDGE
            )
        )
    ],
)
def acknowledge_alert(alert_id: int):
    """Acknowledge an open alert."""

    try:
        alert = update_alert_status(
            alert_id,
            "ACKNOWLEDGED",
        )

        return {
            "alert_id": alert["id"],
            "status": alert["status"],
        }

    except LookupError as error:
        raise HTTPException(
            status_code=404,
            detail=str(error),
        ) from error

    except ValueError as error:
        raise HTTPException(
            status_code=400,
            detail=str(error),
        ) from error

    except sqlite3.Error as error:
        raise HTTPException(
            status_code=500,
            detail="Could not acknowledge alert.",
        ) from error


@app.post(
    "/alerts/{alert_id}/resolve",
    dependencies=[
        _soc_auth_depends(
            _soc_require_permission(
                _soc_permission.ALERTS_RESOLVE
            )
        )
    ],
)
def resolve_alert(alert_id: int):
    """Resolve an open or acknowledged alert."""

    try:
        alert = update_alert_status(
            alert_id,
            "RESOLVED",
        )

        return {
            "alert_id": alert["id"],
            "status": alert["status"],
        }

    except LookupError as error:
        raise HTTPException(
            status_code=404,
            detail=str(error),
        ) from error

    except ValueError as error:
        raise HTTPException(
            status_code=400,
            detail=str(error),
        ) from error

    except sqlite3.Error as error:
        raise HTTPException(
            status_code=500,
            detail="Could not resolve alert.",
        ) from error


# ============================================================
# INCIDENT ENDPOINTS
# ============================================================

@app.get(
    "/incidents",
    dependencies=[
        _soc_auth_depends(
            _soc_require_permission(
                _soc_permission.INCIDENTS_READ
            )
        )
    ],
)
def get_incidents():
    """Retrieve all incidents and associated alerts."""

    try:
        incidents = load_incidents()

        return {
            "total": len(incidents),
            "incidents": [
                asdict(incident)
                for incident in incidents
            ],
        }

    except (OSError, ValueError, sqlite3.Error) as error:
        raise HTTPException(
            status_code=500,
            detail="Could not load incidents.",
        ) from error


@app.get(
    "/incidents/{incident_id}",
    dependencies=[
        _soc_auth_depends(
            _soc_require_permission(
                _soc_permission.INCIDENTS_READ
            )
        )
    ],
)
def get_incident(incident_id: str):
    """Retrieve one incident using its ID."""

    try:
        incidents = load_incidents()

        for incident in incidents:
            if incident.incident_id == incident_id:
                return asdict(incident)

        raise HTTPException(
            status_code=404,
            detail=f"Incident '{incident_id}' not found.",
        )

    except sqlite3.Error as error:
        raise HTTPException(
            status_code=500,
            detail="Could not retrieve incident.",
        ) from error


@app.patch(
    "/incidents/{incident_id}/status",
    dependencies=[
        _soc_auth_depends(
            _soc_require_permission(
                _soc_permission.INCIDENTS_UPDATE
            )
        )
    ],
)
def change_incident_status(
    incident_id: str,
    request: IncidentStatusUpdate,
):
    """Update incident lifecycle status in SQLite."""

    try:
        incident = update_incident_status_in_db(
            incident_id,
            request.status,
        )

        return {
            "message": "Incident status updated successfully.",
            "incident": asdict(incident),
        }

    except LookupError as error:
        raise HTTPException(
            status_code=404,
            detail=str(error),
        ) from error

    except ValueError as error:
        raise HTTPException(
            status_code=400,
            detail=str(error),
        ) from error

    except (OSError, RuntimeError, sqlite3.Error) as error:
        raise HTTPException(
            status_code=500,
            detail="Could not update incident.",
        ) from error


# ============================================================
# ML ALERT ENDPOINTS
# ============================================================

@app.get(
    "/ml-alerts",
    dependencies=[
        _soc_auth_depends(
            _soc_require_permission(
                _soc_permission.ML_READ
            )
        )
    ],
)
def get_ml_alerts(
    source_user: str | None = Query(default=None),
    source_computer: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
):
    """Retrieve ML anomaly alerts with optional filters."""

    try:
        alerts = list_ml_alerts(
            source_user=source_user,
            source_computer=source_computer,
            limit=limit,
            offset=offset,
        )

        return {
            "count": len(alerts),
            "alerts": alerts,
        }

    except ValueError as error:
        raise HTTPException(
            status_code=400,
            detail=str(error),
        ) from error

    except sqlite3.Error as error:
        raise HTTPException(
            status_code=500,
            detail="Could not retrieve ML alerts.",
        ) from error


@app.get(
    "/ml-alerts/stats",
    dependencies=[
        _soc_auth_depends(
            _soc_require_permission(
                _soc_permission.ML_READ
            )
        )
    ],
)
def get_ml_alert_statistics():
    """Return summary statistics for ML anomaly alerts."""

    try:
        with connection_scope() as connection:
            row = connection.execute(
                """
                SELECT
                    COUNT(*) AS total,
                    SUM(
                        CASE
                            WHEN severity = 'UNASSESSED' THEN 1
                            ELSE 0
                        END
                    ) AS unassessed
                FROM ml_alerts
                """
            ).fetchone()

        return {
            "total": row["total"],
            "unassessed": row["unassessed"] or 0,
        }

    except sqlite3.Error as error:
        raise HTTPException(
            status_code=500,
            detail=(
                "Could not retrieve ML alert statistics: "
                f"{error}"
            ),
        ) from error


@app.get(
    "/ml-alerts/{alert_id}",
    dependencies=[
        _soc_auth_depends(
            _soc_require_permission(
                _soc_permission.ML_READ
            )
        )
    ],
)
def get_ml_alert_by_id(alert_id: int):
    """Retrieve one ML anomaly alert using its database ID."""

    try:
        alert = get_ml_alert(alert_id)

        if alert is None:
            raise HTTPException(
                status_code=404,
                detail=f"ML alert with ID {alert_id} not found.",
            )

        return alert

    except ValueError as error:
        raise HTTPException(
            status_code=400,
            detail=str(error),
        ) from error

    except sqlite3.Error as error:
        raise HTTPException(
            status_code=500,
            detail="Could not retrieve ML alert.",
        ) from error

# ============================================================
# AUTHENTICATION API
# ============================================================

from backend.auth.http_router import (
    router as authentication_router,
)

app.include_router(authentication_router)


@app.get(
    "/audit/events",
    dependencies=[
        _soc_auth_depends(
            _soc_require_permission(
                _soc_permission.AUDIT_READ
            )
        )
    ],
)
def get_security_audit_events(
    request: Request,
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0, le=100000),
    event: AuditEvent | None = Query(default=None),
):
    """Retrieve bounded audit history for authorized administrators."""

    state = request.app.state.startup_state

    try:
        events = list_audit_events(
            db_path=state.database_path,
            limit=limit,
            offset=offset,
            event=event,
        )

    except (sqlite3.Error, ValueError, OSError):
        raise HTTPException(
            status_code=503,
            detail="Security audit history is unavailable.",
        ) from None

    return {
        "count": len(events),
        "events": events,
    }



