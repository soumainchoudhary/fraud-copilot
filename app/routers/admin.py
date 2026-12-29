"""Platform Admin endpoints for user governance and active-learning model retraining."""
from __future__ import annotations

import asyncio

from fastapi import APIRouter, Depends, Request

from app.db.repository import repository
from app.scoring.payment_predict import load_payment_model
from app.scoring.payment_train import train_payment_model
from app.security.rbac import UserRole, require_role, resolve_tenant_id

router = APIRouter(
    prefix="/admin",
    tags=["admin"],
    dependencies=[Depends(require_role(UserRole.ADMIN))],
)


@router.get("/users")
def list_platform_users(request: Request, tenant_id: str = "default") -> dict:
    """List registered platform users and their RBAC assignments (Admin only)."""
    effective_tenant = resolve_tenant_id(request, tenant_id)
    users = repository.list_users(tenant_id=effective_tenant)
    return {
        "total": len(users),
        "users": [
            {
                "user_id": u.user_id,
                "email": u.email,
                "display_name": u.display_name,
                "role": u.role,
                "role_title": u.role_title,
                "account_number": u.account_number,
                "is_active": u.is_active,
            }
            for u in users
        ],
    }


@router.post("/retrain-payment")
async def retrain_payment_model_endpoint(request: Request) -> dict:
    """Trigger Payment XGBoost retraining incorporating adjudicated analyst_feedback labels."""
    import app.scoring.payment_predict as pp

    effective_tenant = resolve_tenant_id(request, "default")
    artifact = await asyncio.to_thread(train_payment_model)
    pp._payment_artifact = None
    load_payment_model()
    feedback_count = len(repository.get_feedback_records(tenant_id=effective_tenant))
    return {
        "status": "retrained",
        "model_name": artifact.get("model_name"),
        "threshold": round(float(artifact.get("threshold", 0.5)), 6),
        "metrics": artifact.get("metrics", {}),
        "feedback_samples_included": feedback_count,
    }
