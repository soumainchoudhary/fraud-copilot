"""Role-Based Access Control (RBAC) with granular privilege enforcement."""
from __future__ import annotations

from enum import Enum
from typing import Callable, Optional

import structlog
from fastapi import Header, HTTPException, Request, Security, status

from app.config import get_settings

logger = structlog.get_logger(__name__)


class UserRole(str, Enum):
    """Enterprise security roles."""
    USER = "USER"
    ANALYST_L1 = "ANALYST_L1"
    INVESTIGATOR_L2 = "INVESTIGATOR_L2"
    COMPLIANCE_OFFICER = "COMPLIANCE_OFFICER"
    ADMIN = "ADMIN"


# Role hierarchy weights
ROLE_HIERARCHY: dict[str, int] = {
    UserRole.USER: 5,
    UserRole.ANALYST_L1: 10,
    UserRole.INVESTIGATOR_L2: 20,
    UserRole.COMPLIANCE_OFFICER: 30,
    UserRole.ADMIN: 40,
}


def get_current_role(
    request: Request,
    x_user_role: Optional[str] = Header(None, alias="X-User-Role"),
) -> str:
    """Resolve caller role from verified JWT claims first, preventing header spoofing in production.

    - If request.state.auth_claims contains a verified JWT role, that role is authoritative.
    - In production (API_KEY configured) without a signed JWT, raw X-User-Role headers cannot escalate
      privileges beyond ANALYST_L1.
    - In zero-config dev mode (API_KEY unset), X-User-Role is validated and honored for local testing.
    """
    settings = get_settings()
    valid_roles = {r.value for r in UserRole}

    # 1. Cryptographically verified JWT claims take precedence
    claims = getattr(request.state, "auth_claims", None)
    if isinstance(claims, dict) and claims.get("role"):
        claim_role = str(claims["role"]).strip().upper()
        if claim_role in valid_roles:
            return claim_role
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Invalid security role '{claim_role}' in token.",
        )

    # 2. In production/non-dev mode (or API_KEY set) without JWT, refuse unverified role escalation
    is_dev = settings.environment.strip().lower() == "development"
    if settings.api_key or not is_dev:
        if x_user_role and x_user_role.strip().upper() not in valid_roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Invalid security role '{x_user_role}'. Allowed: {sorted(valid_roles)}",
            )
        if not is_dev and not settings.api_key:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Authentication required to resolve security role.",
            )
        return UserRole.ANALYST_L1.value

    # 3. Dev mode (API_KEY unset)
    if x_user_role:
        role_normalized = x_user_role.strip().upper()
        if role_normalized in valid_roles:
            return role_normalized
        logger.warning("invalid_role_header_rejected", role=x_user_role)
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Invalid security role '{x_user_role}'. Allowed: {sorted(valid_roles)}",
        )

    return UserRole.ADMIN.value


def require_role(*allowed_roles: UserRole | str) -> Callable:
    """FastAPI endpoint dependency ensuring caller has one of the specified roles or higher."""
    allowed_str_roles = {r.value if isinstance(r, UserRole) else str(r).upper() for r in allowed_roles}

    def role_dependency(role: str = Security(get_current_role)) -> str:
        # Check explicit membership or ADMIN override
        if role == UserRole.ADMIN.value or role in allowed_str_roles:
            return role

        logger.warning(
            "rbac_access_denied",
            user_role=role,
            required_roles=list(allowed_str_roles),
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Forbidden: Insufficient privileges. Required role in {sorted(list(allowed_str_roles))}, your role: '{role}'",
        )

    return role_dependency


def resolve_tenant_id(request: Request, requested_tenant: str = "default") -> str:
    """Enforce JWT-bound tenant isolation, blocking cross-tenant parameter tampering."""
    claims = getattr(request.state, "auth_claims", None)
    normalized_req = (requested_tenant or "default").strip() or "default"
    if isinstance(claims, dict) and claims.get("tenant_id"):
        claim_tenant = str(claims["tenant_id"]).strip()
        if normalized_req != "default" and normalized_req != claim_tenant:
            logger.warning(
                "cross_tenant_access_denied",
                token_tenant=claim_tenant,
                requested_tenant=normalized_req,
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Forbidden: Cross-tenant access denied.",
            )
        return claim_tenant
    return normalized_req


def get_actor_identity(request: Request, role: str) -> str:
    """Return the authenticated caller identity for immutable audit logs."""
    claims = getattr(request.state, "auth_claims", None)
    if isinstance(claims, dict):
        return str(claims.get("email") or claims.get("sub") or f"user-{role.lower()}")
    return f"user-{role.lower()}"
