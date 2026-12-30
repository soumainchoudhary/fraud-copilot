"""Health check and orchestration readiness endpoints."""
from pathlib import Path

import structlog
from fastapi import APIRouter, Response, status

from app.config import get_settings
from app.models.schemas import HealthResponse

logger = structlog.get_logger(__name__)
router = APIRouter(tags=["health"])


@router.get("/health", response_model=HealthResponse)
def health() -> HealthResponse:
    """Liveness probe — returns 200 OK if the service is running."""
    return HealthResponse(status="ok")


@router.get("/health/ready")
def readiness(response: Response) -> dict:
    """Readiness probe — verifies core subsystem availability (DB, ML model)."""
    settings = get_settings()
    checks: dict[str, str] = {
        "status": "ready",
        "database": "unknown",
        "model": "unknown",
    }
    is_ready = True

    # Check database connectivity without leaking raw driver connection details
    try:
        from sqlalchemy import text

        from app.db.database import get_engine
        with get_engine().connect() as conn:
            conn.execute(text("SELECT 1"))
        checks["database"] = "connected"
    except Exception as e:
        logger.error("readiness_db_check_failed", error=str(e))
        checks["database"] = "unavailable"
        is_ready = False

    # Check optional Redis connectivity
    if settings.redis_url.strip():
        try:
            import importlib
            redis_mod = importlib.import_module("redis")
            client = redis_mod.Redis.from_url(settings.redis_url.strip(), socket_connect_timeout=2)
            client.ping()
            checks["redis"] = "connected"
        except Exception as e:
            logger.warning("readiness_redis_check_failed", error=str(e))
            checks["redis"] = "unavailable"
    else:
        checks["redis"] = "not_configured"

    # Check ChromaDB persistence directory
    chroma_dir = Path(settings.chroma_persist_dir)
    checks["chroma_db"] = "available" if chroma_dir.exists() else "not_initialized"

    # Check ML model artifacts
    model_path = Path(settings.model_path)
    payment_model_path = Path(settings.payment_model_path)
    checks["model"] = "available" if model_path.exists() else "missing_artifact"
    checks["payment_model"] = "available" if payment_model_path.exists() else "missing_artifact"
    checks["auth_mode"] = "jwt_plus_api_key" if settings.api_key.strip() else "jwt_session_gated"
    checks["llm_pii_redaction"] = "enabled" if settings.redact_llm_pii else "disabled"

    if not is_ready:
        response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
        checks["status"] = "degraded"

    return checks

