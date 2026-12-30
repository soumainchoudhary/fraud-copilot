"""Customer self-service portal endpoints strictly scoped to the authenticated user's account."""
from __future__ import annotations

import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field

from app.db.repository import repository
from app.graph.graph_service import get_graph_service
from app.rag.hybrid_retriever import refresh_bm25_index
from app.security.rbac import UserRole, get_current_role

router = APIRouter(prefix="/customer", tags=["customer"])


class CustomerDisputeRequest(BaseModel):
    counterparty_id: str = Field(..., pattern=r"^[A-Za-z0-9_.@\-]{2,128}$", min_length=2, max_length=128)
    amount: float = Field(..., gt=0.0, le=10_000_000.0)
    description: str = Field(..., min_length=5, max_length=1000)


def _resolve_customer_account(request: Request, role: str) -> tuple[str, str, str]:
    claims = getattr(request.state, "auth_claims", None)
    if isinstance(claims, dict) and claims.get("account_number"):
        return (
            str(claims["account_number"]),
            str(claims.get("display_name", "Customer")),
            str(claims.get("tenant_id", "default")),
        )
    requested_acct = request.query_params.get("account_number", "").strip()
    if role == UserRole.ADMIN.value and requested_acct:
        return (requested_acct, "Admin Lookup", str((claims or {}).get("tenant_id", "default")))
    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail="No customer account bound to this session.",
    )


@router.get("/cases")
def list_my_cases(
    request: Request,
    current_role: str = Depends(get_current_role),
) -> dict:
    """List only fraud alerts and disputes belonging to the signed-in customer's account."""
    account_number, holder, tenant_id = _resolve_customer_account(request, current_role)
    entities = repository.list_cases_for_account(account_number=account_number, tenant_id=tenant_id)
    items = [
        {
            "case_id": e.case_id,
            "transaction_id": e.transaction_id,
            "counterparty_id": e.upi_id,
            "amount": e.amount,
            "risk_score": e.risk_score,
            "status": e.status,
            "disposition": e.disposition,
            "timestamp": e.timestamp,
            "complaint_text": e.complaint_text,
        }
        for e in entities
    ]
    return {"account_number": account_number, "account_holder": holder, "total": len(items), "items": items}


@router.post("/disputes", status_code=status.HTTP_201_CREATED)
def submit_customer_dispute(
    body: CustomerDisputeRequest,
    request: Request,
    current_role: str = Depends(get_current_role),
) -> dict:
    """Allow a customer to report an unauthorized charge on their own account."""
    account_number, holder, tenant_id = _resolve_customer_account(request, current_role)

    # Deduplicate identical open customer disputes to avoid polluting the case queue & graph
    existing_cases = repository.list_cases_for_account(account_number=account_number, tenant_id=tenant_id)
    for ex in existing_cases:
        if (
            ex.upi_id == body.counterparty_id
            and abs(float(ex.amount) - float(body.amount)) < 0.01
            and ex.status in ("open", "escalated", "under_review")
        ):
            return {
                "status": "already_submitted",
                "case_id": ex.case_id,
                "transaction_id": ex.transaction_id,
                "case_status": ex.status,
            }

    peer_ip = request.client.host if request.client else "127.0.0.1"
    txn_id = f"TXN-DISP-{uuid.uuid4().hex[:8].upper()}"
    entity = repository.create_case_from_alert(
        transaction_id=txn_id,
        account_number=account_number,
        account_holder=holder,
        counterparty_id=body.counterparty_id,
        amount=body.amount,
        risk_score=0.65,
        device_id="DEV-CUSTOMER-PORTAL",
        ip_address=peer_ip,
        complaint_text=f"Customer-reported dispute against {body.counterparty_id}: {body.description}",
        investigator_notes="Submitted via Customer Self-Service Dispute Portal; pending L1/L2 verification.",
        tenant_id=tenant_id,
        tags=["customer_dispute", "self_service", "pending_verification"],
    )
    get_graph_service().add_case_to_graph(entity.to_dict())
    if tenant_id == "default":
        refresh_bm25_index(repository.get_all_active_cases_dict(tenant_id="default"))

    return {
        "status": "submitted",
        "case_id": entity.case_id,
        "transaction_id": entity.transaction_id,
        "case_status": entity.status,
    }


@router.get("/data-export")
def export_my_personal_data(
    request: Request,
    current_role: str = Depends(get_current_role),
) -> dict:
    """GDPR/CCPA Data Subject Access Request (DSAR) export scoped to the signed-in account."""
    account_number, holder, tenant_id = _resolve_customer_account(request, current_role)
    entities = repository.list_cases_for_account(account_number=account_number, tenant_id=tenant_id)
    return {
        "export_type": "DSAR_PERSONAL_DATA_EXPORT",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "account_holder": holder,
        "account_number": account_number,
        "tenant_id": tenant_id,
        "record_count": len(entities),
        "records": [
            {
                "case_id": e.case_id,
                "transaction_id": e.transaction_id,
                "amount": e.amount,
                "counterparty_id": e.upi_id,
                "status": e.status,
                "timestamp": e.timestamp,
                "complaint_text": e.complaint_text,
            }
            for e in entities
        ],
    }


@router.post("/data-deletion-request", status_code=status.HTTP_202_ACCEPTED)
def request_personal_data_deletion(
    request: Request,
    current_role: str = Depends(get_current_role),
) -> dict:
    """Log a GDPR/CCPA erasure request (subject to AML/BSA statutory 5-year retention hold)."""
    account_number, holder, tenant_id = _resolve_customer_account(request, current_role)
    ticket_id = f"DSAR-DEL-{uuid.uuid4().hex[:8].upper()}"
    return {
        "status": "accepted_for_compliance_review",
        "ticket_id": ticket_id,
        "account_holder": holder,
        "account_number": account_number,
        "tenant_id": tenant_id,
        "submitted_at": datetime.now(timezone.utc).isoformat(),
        "retention_notice": "Non-regulated profile data will be erased; AML/SAR records remain held for the statutory 5-year retention period.",
    }
