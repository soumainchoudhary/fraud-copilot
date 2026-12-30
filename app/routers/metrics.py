"""Prometheus metrics endpoint for cloud monitoring and alerting."""
from fastapi import APIRouter, HTTPException, Request, Response, status

from app.config import get_settings
from app.metrics import metrics
from app.security.auth import verify_api_key

router = APIRouter(tags=["observability"])


@router.get("/metrics", include_in_schema=True)
def get_metrics(request: Request) -> Response:
    """Export Prometheus-formatted performance and security telemetry.

    Public in local development; requires authentication outside development.
    """
    settings = get_settings()
    if settings.environment.strip().lower() != "development":
        api_key = request.headers.get("X-API-Key")
        auth_hdr = request.headers.get("Authorization", "")
        bearer_creds = None
        if auth_hdr.lower().startswith("bearer "):
            from fastapi.security import HTTPAuthorizationCredentials
            bearer_creds = HTTPAuthorizationCredentials(scheme="Bearer", credentials=auth_hdr[7:].strip())
        try:
            verify_api_key(request=request, provided_key=api_key, bearer=bearer_creds)
        except HTTPException:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Authentication required to access /metrics outside development.",
            )
    return Response(
        content=metrics.export_text(),
        media_type="text/plain; version=0.0.4",
    )
