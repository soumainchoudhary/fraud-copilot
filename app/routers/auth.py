"""Authentication router: credential sign-in, demo role login, session inspection, and JWT issuance."""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field

from app.config import get_settings
from app.db.repository import repository
from app.security.auth import create_access_token, revoke_token, verify_api_key, verify_password
from app.security.rbac import UserRole

router = APIRouter(prefix="/auth", tags=["auth"])

# Authoritative server-side role -> workspace routing and allowed UI tabs
ROLE_WORKSPACE_CONFIG: dict[str, dict] = {
    UserRole.USER.value: {
        "landing_tab": "customer",
        "allowed_tabs": ["customer"],
        "description": "Self-service cardholder portal to monitor personal transactions and file fraud disputes.",
    },
    UserRole.ANALYST_L1.value: {
        "landing_tab": "cases",
        "allowed_tabs": ["cases", "copilot"],
        "description": "Tier-1 triage queue with PII-redacted case review and Hybrid RAG assistance.",
    },
    UserRole.INVESTIGATOR_L2.value: {
        "landing_tab": "scoring",
        "allowed_tabs": ["scoring", "cases", "copilot"],
        "description": "Full fraud forensics, live velocity scoring, mule network graphs, and feedback labeling.",
    },
    UserRole.COMPLIANCE_OFFICER.value: {
        "landing_tab": "compliance",
        "allowed_tabs": ["compliance", "cases", "copilot"],
        "description": "Escalated SAR/STR regulatory workbench for FIU-IND and US FinCEN filings.",
    },
    UserRole.ADMIN.value: {
        "landing_tab": "admin",
        "allowed_tabs": ["admin", "scoring", "cases", "compliance", "copilot"],
        "description": "Full platform governance, user directory, MLOps retraining, drift/shadow, and all ops.",
    },
}


class TokenRequest(BaseModel):
    subject: str = Field(default="investigator", min_length=2, max_length=64)
    role: UserRole = Field(default=UserRole.ANALYST_L1)
    tenant_id: str = Field(default="default", min_length=1, max_length=64)


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    role: str
    tenant_id: str
    expires_in: int = 3600


class LoginRequest(BaseModel):
    email: str = Field(..., min_length=3, max_length=128)
    password: str = Field(..., min_length=3, max_length=128)


class DemoLoginRequest(BaseModel):
    user_id: str = Field(..., min_length=2, max_length=64)


def _build_session_response(user) -> dict:
    cfg = ROLE_WORKSPACE_CONFIG.get(user.role, ROLE_WORKSPACE_CONFIG[UserRole.USER.value])
    extra = {"display_name": user.display_name, "email": user.email}
    if user.account_number:
        extra["account_number"] = user.account_number
    token = create_access_token(
        sub=user.user_id,
        role=user.role,
        tenant_id=user.tenant_id,
        expires_in_seconds=3600,
        extra_claims=extra,
    )
    return {
        "access_token": token,
        "token_type": "bearer",
        "expires_in": 3600,
        "user": {
            "user_id": user.user_id,
            "email": user.email,
            "display_name": user.display_name,
            "role": user.role,
            "role_title": user.role_title,
            "tenant_id": user.tenant_id,
            "account_number": user.account_number,
            "landing_tab": cfg["landing_tab"],
            "allowed_tabs": cfg["allowed_tabs"],
        },
    }


@router.post("/token", response_model=TokenResponse, dependencies=[Depends(verify_api_key)])
def issue_token(req: TokenRequest, request: Request) -> TokenResponse:
    """Issue a signed HMAC-SHA256 JWT bound to a validated RBAC role and tenant.

    Requires an authenticated ADMIN JWT or configured integration API key (capped below ADMIN for API-key-only calls).
    """
    settings = get_settings()
    claims = getattr(request.state, "auth_claims", None)
    if isinstance(claims, dict):
        if str(claims.get("role", "")).upper() != UserRole.ADMIN.value:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Only ADMIN sessions can mint additional JWT tokens.",
            )
    elif settings.api_key.strip() and req.role == UserRole.ADMIN:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Shared API key cannot self-mint ADMIN JWTs.",
        )

    if req.role.value not in {r.value for r in UserRole}:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Unsupported role")
    token = create_access_token(
        sub=req.subject,
        role=req.role.value,
        tenant_id=req.tenant_id,
        expires_in_seconds=3600,
    )
    return TokenResponse(
        access_token=token,
        role=req.role.value,
        tenant_id=req.tenant_id,
    )


@router.post("/login")
def login_with_credentials(req: LoginRequest) -> dict:
    """Authenticate a user by email and password and return a role-scoped JWT + workspace layout."""
    user = repository.get_user_by_email(req.email)
    if not user or not verify_password(req.password, user.password_hash):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password.",
        )
    return _build_session_response(user)


def _demo_login_enabled() -> bool:
    settings = get_settings()
    return bool(settings.enable_demo_login and settings.environment.strip().lower() != "production")


@router.get("/demo-accounts")
def list_demo_accounts() -> dict:
    """List seeded personas for the Sign-In UI when demo login is enabled."""
    if not _demo_login_enabled():
        return {"enabled": False, "accounts": []}

    users = repository.list_users()
    accounts = [
        {
            "user_id": u.user_id,
            "display_name": u.display_name,
        }
        for u in users
    ]
    return {"enabled": True, "accounts": accounts}


@router.post("/demo-login")
def demo_login(req: DemoLoginRequest) -> dict:
    """Sign in as a seeded demo persona when ENABLE_DEMO_LOGIN=true and not production."""
    if not _demo_login_enabled():
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Demo login is disabled.")
    user = repository.get_user_by_id(req.user_id)
    if not user:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Account not found.")
    return _build_session_response(user)


@router.post("/logout", dependencies=[Depends(verify_api_key)])
def logout_session(request: Request) -> dict:
    """Revoke the caller's active Bearer JWT immediately."""
    claims = getattr(request.state, "auth_claims", None)
    if isinstance(claims, dict):
        revoke_token(str(claims.get("jti", "")), int(claims.get("exp", 0)))
    return {"status": "logged_out"}


@router.get("/me", dependencies=[Depends(verify_api_key)])
def get_current_session(request: Request) -> dict:
    """Return the authenticated caller's profile and server-enforced workspace permissions."""
    claims = getattr(request.state, "auth_claims", None)
    if not isinstance(claims, dict):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Bearer session required.")
    role = str(claims.get("role", UserRole.USER.value)).upper()
    cfg = ROLE_WORKSPACE_CONFIG.get(role, ROLE_WORKSPACE_CONFIG[UserRole.USER.value])
    return {
        "user_id": claims.get("sub"),
        "email": claims.get("email", ""),
        "display_name": claims.get("display_name", claims.get("sub", "User")),
        "role": role,
        "tenant_id": claims.get("tenant_id", "default"),
        "account_number": claims.get("account_number"),
        "landing_tab": cfg["landing_tab"],
        "allowed_tabs": cfg["allowed_tabs"],
    }
