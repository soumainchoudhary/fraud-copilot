"""Case management endpoints backed by multi-tenant repository, entity graphs, and SAR compliance."""
from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from typing import Optional

import structlog
from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from fastapi import Path as FastAPIPath

from app.compliance.sar_generator import generate_sar_dossier, generate_sar_xml
from app.db.repository import repository
from app.graph.graph_service import get_graph_service
from app.metrics import metrics
from app.models.schemas import (
    CaseItem,
    CaseListResponse,
    CaseStatsResponse,
    CaseUpdateRequest,
)
from app.rag.hybrid_retriever import refresh_bm25_index
from app.rag.ingest import delete_case_from_vector_store, ingest_cases
from app.rag.retriever import clear_retrieval_cache
from app.security.pii_masker import mask_case_dict
from app.security.rbac import (
    UserRole,
    get_actor_identity,
    get_current_role,
    require_role,
    resolve_tenant_id,
)

logger = structlog.get_logger(__name__)
router = APIRouter(
    prefix="/cases",
    tags=["cases"],
    dependencies=[
        Depends(
            require_role(
                UserRole.ANALYST_L1,
                UserRole.INVESTIGATOR_L2,
                UserRole.COMPLIANCE_OFFICER,
                UserRole.ADMIN,
            )
        )
    ],
)


def _load_cases() -> list[dict]:
    """Backward-compatible loader delegating to the enterprise repository."""
    # Ensure seeded
    repository.seed_if_empty()
    return repository.get_all_active_cases_dict()


def _serialize_case(case_dict: dict, role: str) -> CaseItem:
    """Serialize case dict to CaseItem, redacting sensitive PII for L1 analysts."""
    if role == UserRole.ANALYST_L1.value:
        case_dict = mask_case_dict(case_dict)
    return CaseItem(**case_dict)


def _sync_in_memory_indexes(tenant_id: str = "default") -> None:
    """Keep NetworkX entity graph, BM25 sparse index, and retrieval cache synchronized after mutations."""
    clear_retrieval_cache()
    if tenant_id != "default":
        return
    try:
        active_cases = repository.get_all_active_cases_dict(tenant_id=tenant_id)
        get_graph_service().build_graph(active_cases)
        refresh_bm25_index(active_cases)
    except Exception as e:
        logger.warning("in_memory_index_sync_failed", error=str(e))


@router.get("/stats", response_model=CaseStatsResponse)
def get_case_stats(
    request: Request,
    tenant_id: str = Query("default", description="Tenant ID"),
    current_role: str = Depends(get_current_role),
) -> CaseStatsResponse:
    """Get aggregated statistics across active case records within tenant."""
    effective_tenant = resolve_tenant_id(request, tenant_id)
    _load_cases()
    return repository.get_case_stats(tenant_id=effective_tenant)


@router.get("", response_model=CaseListResponse)
def list_cases(
    request: Request,
    status: Optional[str] = Query(None, description="Filter by status (open, escalated, under_review, resolved)"),
    search: Optional[str] = Query(None, description="Search by case ID, account, UPI, or customer name"),
    min_risk: Optional[float] = Query(None, ge=0.0, le=1.0, description="Filter cases with risk >= min_risk"),
    page: int = Query(1, ge=1, description="Page number"),
    page_size: int = Query(20, ge=1, le=100, description="Items per page"),
    tenant_id: str = Query("default", description="Tenant ID for multi-tenant isolation"),
    current_role: str = Depends(get_current_role),
) -> CaseListResponse:
    """List and filter fraud cases with pagination and multi-tenant isolation."""
    status_str = status if isinstance(status, str) else None
    search_str = search if isinstance(search, str) else None
    min_risk_val = min_risk if isinstance(min_risk, (int, float)) else None
    page_val = page if isinstance(page, int) else 1
    page_size_val = page_size if isinstance(page_size, int) else 20
    tenant_str = resolve_tenant_id(request, tenant_id if isinstance(tenant_id, str) else "default")

    entities, total = repository.list_cases(
        tenant_id=tenant_str,
        status=status_str,
        search=search_str,
        min_risk=min_risk_val,
        page=page_val,
        page_size=page_size_val,
    )

    items = [_serialize_case(e.to_dict(), current_role) for e in entities]
    return CaseListResponse(
        total=total,
        page=page_val,
        page_size=page_size_val,
        items=items,
    )


@router.get("/{case_id}", response_model=CaseItem)
def get_case(
    request: Request,
    case_id: str = FastAPIPath(..., pattern=r"^[A-Za-z0-9_\-]{1,64}$", description="Valid alphanumeric Case ID"),
    tenant_id: str = Query("default", description="Tenant ID"),
    current_role: str = Depends(get_current_role),
) -> CaseItem:
    """Retrieve details for a single case by ID."""
    effective_tenant = resolve_tenant_id(request, tenant_id)
    entity = repository.get_case(case_id=case_id, tenant_id=effective_tenant)
    if not entity:
        raise HTTPException(status_code=404, detail=f"Case {case_id} not found")
    return _serialize_case(entity.to_dict(), current_role)


@router.patch("/{case_id}", response_model=CaseItem)
def update_case(
    request: Request,
    case_id: str = FastAPIPath(..., pattern=r"^[A-Za-z0-9_\-]{1,64}$", description="Valid alphanumeric Case ID"),
    update: CaseUpdateRequest = ...,
    tenant_id: str = Query("default", description="Tenant ID"),
    current_role: str = Depends(get_current_role),
) -> CaseItem:
    """Update case status, assignment, or append timestamped investigator notes."""
    if current_role == UserRole.ANALYST_L1.value:
        if update.disposition in ("confirmed_fraud", "false_positive") or update.status in ("resolved", "closed"):
            raise HTTPException(
                status_code=403,
                detail="Forbidden: ANALYST_L1 cannot adjudicate fraud labels or close cases.",
            )

    effective_tenant = resolve_tenant_id(request, tenant_id)
    actor = get_actor_identity(request, current_role)
    entity = repository.update_case(
        case_id=case_id,
        update=update,
        actor=actor,
        role=current_role,
        tenant_id=effective_tenant,
    )
    if not entity:
        raise HTTPException(status_code=404, detail=f"Case {case_id} not found")

    metrics.inc_case_update()
    try:
        ingest_cases(cases=[entity.to_dict()])
    except Exception as e:
        logger.warning("case_update_vector_sync_failed", case_id=entity.case_id, error=str(e))
    _sync_in_memory_indexes(tenant_id=effective_tenant)
    logger.info(
        "case_updated",
        case_id=entity.case_id,
        status=entity.status,
        assigned_to=entity.assigned_to,
        actor=actor,
        role=current_role,
    )
    return _serialize_case(entity.to_dict(), current_role)


@router.delete("/{case_id}", dependencies=[Depends(require_role(UserRole.ADMIN))])
def delete_case(
    request: Request,
    case_id: str = FastAPIPath(..., pattern=r"^[A-Za-z0-9_\-]{1,64}$", description="Valid alphanumeric Case ID"),
    tenant_id: str = Query("default", description="Tenant ID"),
    current_role: str = Depends(get_current_role),
):
    """Soft-delete a case record (Admin privileged operation)."""
    effective_tenant = resolve_tenant_id(request, tenant_id)
    actor = get_actor_identity(request, current_role)
    success = repository.soft_delete_case(
        case_id=case_id,
        actor=actor,
        role=current_role,
        tenant_id=effective_tenant,
    )
    if not success:
        raise HTTPException(status_code=404, detail=f"Case {case_id} not found")
    delete_case_from_vector_store(case_id)
    _sync_in_memory_indexes(tenant_id=effective_tenant)
    return {"status": "success", "message": f"Case {case_id} soft deleted"}


@router.get("/{case_id}/network")
def get_case_network(
    request: Request,
    case_id: str = FastAPIPath(..., pattern=r"^[A-Za-z0-9_\-]{1,64}$", description="Valid alphanumeric Case ID"),
    hops: int = Query(2, ge=1, le=4, description="Graph traversal hop radius"),
    tenant_id: str = Query("default", description="Tenant ID"),
):
    """Retrieve entity relationship subgraph and shared mule linkages for a case."""
    effective_tenant = resolve_tenant_id(request, tenant_id)
    entity = repository.get_case(case_id=case_id, tenant_id=effective_tenant)
    if not entity:
        raise HTTPException(status_code=404, detail=f"Case {case_id} not found")

    graph_svc = get_graph_service()
    subgraph = graph_svc.get_subgraph_for_case(case_id=case_id, hops=hops)
    mule_rings = graph_svc.detect_mule_rings(min_cases=2)
    relevant_rings = [r for r in mule_rings if case_id.upper() in [c.upper() for c in r.get("linked_cases", [])]]

    return {
        "case_id": case_id,
        "graph": subgraph,
        "mule_ring_alerts": relevant_rings,
    }


@router.post("/{case_id}/sar", dependencies=[Depends(require_role(UserRole.COMPLIANCE_OFFICER, UserRole.ADMIN))])
def generate_case_sar(
    request: Request,
    case_id: str = FastAPIPath(..., pattern=r"^[A-Za-z0-9_\-]{1,64}$", description="Valid alphanumeric Case ID"),
    format: str = Query("xml", pattern=r"^(xml|json)$", description="Export format: xml or json"),
    jurisdiction: str = Query("US_FINCEN", pattern=r"^(US_FINCEN|IN_FIU_IND)$", description="Regulatory jurisdiction"),
    redact_pii: bool = Query(False, description="Redact sensitive PII in SAR narrative & payload"),
    tenant_id: str = Query("default", description="Tenant ID"),
    current_role: str = Depends(get_current_role),
):
    """Generate regulatory Suspicious Activity Report (FinCEN BSA XML or India FIU-IND STR)."""
    effective_tenant = resolve_tenant_id(request, tenant_id)
    entity = repository.get_case(case_id=case_id, tenant_id=effective_tenant)
    if not entity:
        raise HTTPException(status_code=404, detail=f"Case {case_id} not found")

    case_dict = entity.to_dict()
    safe_filename_id = re.sub(r"[^A-Za-z0-9_\-]", "", case_id).upper()
    actor = get_actor_identity(request, current_role)

    repository.record_sar_filing(
        case_id=entity.case_id,
        jurisdiction=jurisdiction,
        export_format=format,
        redact_pii=redact_pii,
        actor=actor,
        role=current_role,
        tenant_id=effective_tenant,
    )

    if format == "json":
        dossier = generate_sar_dossier(
            case_dict,
            investigator_id=actor,
            redact_pii=redact_pii,
            jurisdiction=jurisdiction,
        )
        return dossier

    xml_content = generate_sar_xml(case_dict, jurisdiction=jurisdiction, redact_pii=redact_pii)
    prefix = "STR_FIUIND" if jurisdiction == "IN_FIU_IND" else "SAR_FinCEN"
    return Response(
        content=xml_content,
        media_type="application/xml",
        headers={
            "Content-Disposition": f'attachment; filename="{prefix}_{safe_filename_id}.xml"'
        },
    )


@router.get("/{case_id}/export")
def export_case_report(
    request: Request,
    case_id: str = FastAPIPath(..., pattern=r"^[A-Za-z0-9_\-]{1,64}$", description="Valid alphanumeric Case ID"),
    tenant_id: str = Query("default", description="Tenant ID"),
    current_role: str = Depends(get_current_role),
):
    """Export forensic report for a case as downloadable JSON for compliance & filing."""
    effective_tenant = resolve_tenant_id(request, tenant_id)
    entity = repository.get_case(case_id=case_id, tenant_id=effective_tenant)
    if not entity:
        raise HTTPException(status_code=404, detail=f"Case {case_id} not found")

    c = entity.to_dict()
    if current_role == UserRole.ANALYST_L1.value:
        c = mask_case_dict(c)
    export_data = {
        "report_type": "FORENSIC_FRAUD_INCIDENT_DOSSIER",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "case_metadata": {
            "case_id": c.get("case_id"),
            "transaction_id": c.get("transaction_id"),
            "status": c.get("status"),
            "risk_score": c.get("risk_score"),
            "assigned_to": c.get("assigned_to"),
            "created_at": c.get("created_at"),
        },
        "entity_details": {
            "account_holder": c.get("account_holder"),
            "account_number": c.get("account_number"),
            "upi_id": c.get("upi_id"),
            "card_last4": c.get("card_last4"),
            "phone": c.get("phone"),
            "email": c.get("email"),
            "address": c.get("address"),
            "linked_accounts": c.get("linked_accounts", []),
        },
        "financial_telemetry": {
            "amount": c.get("amount"),
            "timestamp": c.get("timestamp"),
        },
        "investigation_trail": {
            "complaint_text": c.get("complaint_text"),
            "investigator_notes": c.get("investigator_notes"),
        },
    }
    content = json.dumps(export_data, indent=2)
    safe_filename_id = re.sub(r"[^A-Za-z0-9_\-]", "", case_id).upper()
    return Response(
        content=content,
        media_type="application/json",
        headers={
            "Content-Disposition": f'attachment; filename="case_{safe_filename_id}_report.json"'
        },
    )
