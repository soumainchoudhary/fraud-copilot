"""Authentication router: credential sign-in, demo role login, session inspection, and JWT issuance."""
from __future__ import annotations

import threading
import time

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from pydantic import BaseModel, Field

from app.config import get_settings
from app.db.repository import repository
from app.security.auth import create_access_token, revoke_token, verify_api_key, verify_password
from app.security.rbac import UserRole

router = APIRouter(prefix="/auth", tags=["auth"])

# Per-account login brute-force protection (5 failed attempts -> 15 minute lockout)
# Uses Redis when REDIS_URL is configured for cross-worker consistency, with memory fallback.
_MAX_LOGIN_FAILURES = 5
_LOCKOUT_SECONDS = 900
_login_guard_lock = threading.Lock()
_failed_logins: dict[str, list[float]] = {}
_locked_until: dict[str, float] = {}
_login_redis_client = None
_login_redis_checked = False


def _get_login_redis():
    global _login_redis_client, _login_redis_checked
    if _login_redis_checked:
        return _login_redis_client
    _login_redis_checked = True
    import os
    target_url = os.getenv("REDIS_URL") or get_settings().redis_url
    if target_url:
        try:
            import importlib
            redis_mod = importlib.import_module("redis")
            client = redis_mod.Redis.from_url(target_url, decode_responses=True)
            client.ping()
            _login_redis_client = client
        except Exception:
            _login_redis_client = None
    return _login_redis_client


def reset_login_guard() -> None:
    """Reset in-memory login failure counters (used by tests)."""
    with _login_guard_lock:
        _failed_logins.clear()
        _locked_until.clear()


def _check_login_lockout(email_key: str) -> None:
    redis_client = _get_login_redis()
    if redis_client is not None:
        try:
            ttl = redis_client.ttl(f"auth:lock:{email_key}")
            if ttl and int(ttl) > 0:
                raise HTTPException(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    detail="Too many failed login attempts. Account temporarily locked.",
                    headers={"Retry-After": str(int(ttl))},
                )
        except HTTPException:
            raise
        except Exception:
            pass
    now = time.time()
    with _login_guard_lock:
        until = _locked_until.get(email_key, 0.0)
        if until > now:
            retry_after = max(1, int(until - now))
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Too many failed login attempts. Account temporarily locked.",
                headers={"Retry-After": str(retry_after)},
            )
        if until:
            _locked_until.pop(email_key, None)


def _record_login_failure(email_key: str) -> None:
    redis_client = _get_login_redis()
    if redis_client is not None:
        try:
            fail_key = f"auth:fail:{email_key}"
            count = redis_client.incr(fail_key)
            if count == 1:
                redis_client.expire(fail_key, _LOCKOUT_SECONDS)
            if count >= _MAX_LOGIN_FAILURES:
                redis_client.setex(f"auth:lock:{email_key}", _LOCKOUT_SECONDS, "1")
                redis_client.delete(fail_key)
            return
        except Exception:
            pass
    now = time.time()
    cutoff = now - _LOCKOUT_SECONDS
    with _login_guard_lock:
        attempts = [t for t in _failed_logins.get(email_key, []) if t > cutoff]
        attempts.append(now)
        _failed_logins[email_key] = attempts
        if len(attempts) >= _MAX_LOGIN_FAILURES:
            _locked_until[email_key] = now + _LOCKOUT_SECONDS
            _failed_logins.pop(email_key, None)


def _clear_login_failures(email_key: str) -> None:
    redis_client = _get_login_redis()
    if redis_client is not None:
        try:
            redis_client.delete(f"auth:fail:{email_key}", f"auth:lock:{email_key}")
        except Exception:
            pass
    with _login_guard_lock:
        _failed_logins.pop(email_key, None)
        _locked_until.pop(email_key, None)


def _set_session_cookie(response: Response | None, token: str) -> None:
    if response is None:
        return
    import secrets
    is_prod = get_settings().environment.strip().lower() == "production"
    response.set_cookie(
        key="fraud_copilot_jwt",
        value=token,
        httponly=True,
        secure=is_prod,
        samesite="lax",
        max_age=3600,
        path="/",
    )
    response.set_cookie(
        key="fraud_copilot_csrf",
        value=secrets.token_urlsafe(24),
        httponly=False,
        secure=is_prod,
        samesite="lax",
        max_age=3600,
        path="/",
    )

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
    extra = {"display_name": user.display_name, "email": user.email, "sub_type": "user"}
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
def login_with_credentials(req: LoginRequest, response: Response) -> dict:
    """Authenticate a user by email and password and return a role-scoped JWT + workspace layout."""
    email_key = req.email.strip().lower()
    _check_login_lockout(email_key)
    user = repository.get_user_by_email(req.email)
    if not user or not verify_password(req.password, user.password_hash):
        _record_login_failure(email_key)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password.",
        )
    _clear_login_failures(email_key)
    session_data = _build_session_response(user)
    _set_session_cookie(response, session_data["access_token"])
    return session_data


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
def demo_login(req: DemoLoginRequest, response: Response) -> dict:
    """Sign in as a seeded demo persona when ENABLE_DEMO_LOGIN=true and not production."""
    if not _demo_login_enabled():
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Demo login is disabled.")
    user = repository.get_user_by_id(req.user_id)
    if not user:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Account not found.")
    session_data = _build_session_response(user)
    _set_session_cookie(response, session_data["access_token"])
    return session_data


@router.post("/logout", dependencies=[Depends(verify_api_key)])
def logout_session(request: Request, response: Response) -> dict:
    """Revoke the caller's active Bearer JWT immediately and clear session cookie."""
    claims = getattr(request.state, "auth_claims", None)
    if isinstance(claims, dict):
        revoke_token(str(claims.get("jti", "")), int(claims.get("exp", 0)))
    response.delete_cookie(key="fraud_copilot_jwt", path="/")
    response.delete_cookie(key="fraud_copilot_csrf", path="/")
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
