"""Public legal, privacy policy, and terms of service endpoints."""
from fastapi import APIRouter

router = APIRouter(prefix="/legal", tags=["legal"])


@router.get("/terms")
def terms_of_service() -> dict:
    """Return platform Terms of Service metadata and core usage clauses."""
    return {
        "document": "Terms of Service",
        "version": "1.0",
        "effective_date": "2026-01-01",
        "sections": [
            "Authorized financial-crime investigation and fraud scoring use only.",
            "Strict role-based access control and audit logging apply to every account action.",
            "Generated SAR/STR drafts require human Compliance Officer review prior to filing.",
        ],
    }


@router.get("/privacy")
def privacy_policy() -> dict:
    """Return platform Privacy Policy, PII handling, and GDPR/CCPA rights summary."""
    return {
        "document": "Privacy Policy",
        "version": "1.0",
        "effective_date": "2026-01-01",
        "data_minimization": "LLM context and L1 views apply automated PII redaction.",
        "retention": "AML/SAR records are retained for 5 years per statutory BSA/PMLA requirements.",
        "dsar_endpoints": {
            "export": "GET /customer/data-export",
            "deletion_request": "POST /customer/data-deletion-request",
        },
        "cookies": "Uses strictly necessary HttpOnly session and CSRF cookies; no advertising trackers.",
    }
