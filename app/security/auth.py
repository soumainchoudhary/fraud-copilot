"""API Key and HMAC-SHA256 JWT Authentication with constant-time verification."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import threading
import time
from typing import Any, Optional

import structlog
from fastapi import HTTPException, Request, Security, status
from fastapi.security import APIKeyHeader, HTTPAuthorizationCredentials, HTTPBearer

from app.config import get_settings

logger = structlog.get_logger(__name__)

api_key_header = APIKeyHeader(name="X-API-Key", auto_error=False)
bearer_scheme = HTTPBearer(auto_error=False)

_DEV_PLACEHOLDER_SECRET = "fraud-copilot-dev-jwt-secret-change-in-prod"
_PROCESS_EPHEMERAL_SECRET = secrets.token_urlsafe(48)
_revocation_lock = threading.Lock()
_revoked_jtis: dict[str, int] = {}
_revocation_redis_client: Any = None
_revocation_redis_checked = False


def _get_revocation_redis() -> Any:
    """Lazily connect to Redis for cross-worker JWT revocation when REDIS_URL is configured."""
    global _revocation_redis_client, _revocation_redis_checked
    if _revocation_redis_checked:
        return _revocation_redis_client
    _revocation_redis_checked = True
    target_url = os.getenv("REDIS_URL") or get_settings().redis_url
    if target_url:
        try:
            import importlib
            redis_mod = importlib.import_module("redis")
            client = redis_mod.Redis.from_url(target_url, decode_responses=True)
            client.ping()
            _revocation_redis_client = client
            logger.info("jwt_revocation_redis_connected")
        except Exception as e:
            logger.warning("jwt_revocation_redis_unavailable_using_memory", error=str(e))
            _revocation_redis_client = None
    return _revocation_redis_client


def _get_jwt_signing_key() -> bytes:
    """Return configured JWT secret or an ephemeral CSPRNG secret in non-production environments."""
    settings = get_settings()
    configured = settings.auth_secret_key.strip()
    is_prod = settings.environment.strip().lower() == "production"
    if not configured or configured == _DEV_PLACEHOLDER_SECRET or len(configured) < 32:
        if is_prod:
            raise RuntimeError(
                "Production configuration error: AUTH_SECRET_KEY must be set to a strong non-default secret (>= 32 chars)."
            )
        return _PROCESS_EPHEMERAL_SECRET.encode("utf-8")
    return configured.encode("utf-8")


def revoke_token(jti: str, exp: int = 0) -> None:
    """Record a revoked JWT identifier until its natural expiry (Redis + in-memory fallback)."""
    if not jti:
        return
    now = int(time.time())
    expiry_ts = max(exp, now + 3600)
    ttl = max(1, expiry_ts - now)
    redis_client = _get_revocation_redis()
    if redis_client is not None:
        try:
            redis_client.setex(f"revoked_jti:{jti}", ttl, "1")
        except Exception as e:
            logger.warning("jwt_revocation_redis_write_failed", error=str(e))
    with _revocation_lock:
        # Prune expired entries opportunistically
        expired = [k for k, v in _revoked_jtis.items() if v < now]
        for k in expired:
            del _revoked_jtis[k]
        _revoked_jtis[jti] = expiry_ts


def is_token_revoked(jti: str | None) -> bool:
    """Return True if a token identifier was explicitly revoked."""
    if not jti:
        return False
    redis_client = _get_revocation_redis()
    if redis_client is not None:
        try:
            if redis_client.exists(f"revoked_jti:{jti}"):
                return True
        except Exception as e:
            logger.warning("jwt_revocation_redis_read_failed", error=str(e))
    now = int(time.time())
    with _revocation_lock:
        exp = _revoked_jtis.get(jti)
        if exp is None:
            return False
        if exp < now:
            del _revoked_jtis[jti]
            return False
        return True


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(data: str) -> bytes:
    padding = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + padding)


def create_access_token(
    sub: str,
    role: str,
    tenant_id: str = "default",
    expires_in_seconds: int = 3600,
    extra_claims: dict[str, Any] | None = None,
) -> str:
    """Mint an HMAC-SHA256 signed JWT carrying identity, RBAC role, jti, and tenant_id."""
    now = int(time.time())
    header = {"alg": "HS256", "typ": "JWT"}
    payload: dict[str, Any] = {
        "sub": sub,
        "role": role,
        "tenant_id": tenant_id,
        "jti": secrets.token_hex(12),
        "iat": now,
        "exp": now + expires_in_seconds,
    }
    if extra_claims:
        payload.update(extra_claims)
    signing_input = (
        f"{_b64url_encode(json.dumps(header, separators=(',', ':')).encode('utf-8'))}."
        f"{_b64url_encode(json.dumps(payload, separators=(',', ':')).encode('utf-8'))}"
    )
    sig = hmac.new(
        _get_jwt_signing_key(),
        signing_input.encode("utf-8"),
        hashlib.sha256,
    ).digest()
    return f"{signing_input}.{_b64url_encode(sig)}"


def decode_access_token(token: str) -> dict[str, Any]:
    """Verify HMAC-SHA256 JWT header, signature, expiration, and revocation status."""
    parts = token.split(".")
    if len(parts) != 3:
        raise ValueError("Malformed JWT structure")

    header = json.loads(_b64url_decode(parts[0]).decode("utf-8"))
    if header.get("alg") != "HS256" or header.get("typ") != "JWT":
        raise ValueError("Unsupported JWT algorithm or type")

    signing_input = f"{parts[0]}.{parts[1]}"
    expected_sig = hmac.new(
        _get_jwt_signing_key(),
        signing_input.encode("utf-8"),
        hashlib.sha256,
    ).digest()
    provided_sig = _b64url_decode(parts[2])

    if not hmac.compare_digest(expected_sig, provided_sig):
        raise ValueError("Invalid JWT signature")

    payload = json.loads(_b64url_decode(parts[1]).decode("utf-8"))
    if int(payload.get("exp", 0)) < int(time.time()):
        raise ValueError("JWT token expired")
    if is_token_revoked(payload.get("jti")):
        raise ValueError("JWT token has been revoked")
    return payload


def verify_api_key(
    request: Request,
    provided_key: Optional[str] = Security(api_key_header),
    bearer: Optional[HTTPAuthorizationCredentials] = Security(bearer_scheme),
) -> Optional[str]:
    """Verify incoming Bearer JWT or X-API-Key using constant-time comparison.

    - If Authorization: Bearer <jwt> is provided, verifies signature, DB active state, and attaches claims.
    - If X-API-Key is provided, verifies against settings.api_key via secrets.compare_digest.
    - If settings.api_key is empty (dev mode), unauthenticated access is permitted unless an invalid credential was supplied.
    """
    settings = get_settings()
    configured_key = settings.api_key.strip()
    is_dev = settings.environment.strip().lower() == "development"

    # 1. Check Bearer JWT header or HttpOnly session cookie if supplied
    using_cookie = not (bearer and bearer.credentials) and bool(request.cookies.get("fraud_copilot_jwt", "").strip())
    raw_token = (
        bearer.credentials.strip()
        if (bearer and bearer.credentials)
        else request.cookies.get("fraud_copilot_jwt", "").strip()
    )
    if raw_token:
        # Enforce double-submit CSRF protection for state-changing cookie-authenticated requests
        if using_cookie and request.method.upper() in ("POST", "PUT", "PATCH", "DELETE"):
            csrf_cookie = request.cookies.get("fraud_copilot_csrf", "").strip()
            csrf_header = request.headers.get("X-CSRF-Token", "").strip()
            if not csrf_cookie or not csrf_header or not hmac.compare_digest(csrf_cookie, csrf_header):
                logger.warning("auth_failed_csrf_mismatch", path=request.url.path)
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="CSRF token missing or invalid.",
                )
        try:
            claims = decode_access_token(raw_token)
            sub = str(claims.get("sub", ""))
            # For persisted user accounts, ensure account is still active and role was not demoted
            if claims.get("sub_type") == "user" or sub.startswith("user-"):
                from app.db.repository import repository
                db_user = repository.get_user_by_id(sub)
                if not db_user or not db_user.is_active:
                    raise ValueError("User account disabled or removed")
                claims["role"] = db_user.role
                claims["tenant_id"] = db_user.tenant_id
            request.state.auth_claims = claims
            return sub
        except Exception as e:
            logger.warning("auth_failed_invalid_jwt", error=str(e))
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or expired Bearer token.",
                headers={"WWW-Authenticate": "Bearer"},
            )

    # 2. Only allow unauthenticated pass-through in explicit development mode with no API key
    if not configured_key:
        if is_dev:
            return None
        logger.warning("auth_failed_fail_closed_no_credentials", environment=settings.environment)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    if not provided_key:
        logger.warning("auth_failed_missing_key")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required. Provide a valid 'X-API-Key' header.",
            headers={"WWW-Authenticate": "ApiKey"},
        )

    if not secrets.compare_digest(provided_key.strip(), configured_key):
        logger.warning("auth_failed_invalid_key")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid API Key provided.",
            headers={"WWW-Authenticate": "ApiKey"},
        )

    return provided_key


def hash_password(password: str, salt: str | None = None) -> str:
    """Hash a password using PBKDF2-HMAC-SHA256."""
    use_salt = salt or secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), use_salt.encode("utf-8"), 120_000)
    return f"pbkdf2_sha256${use_salt}${dk.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    """Verify a plaintext password against a stored PBKDF2-HMAC-SHA256 hash."""
    try:
        alg, salt, digest_hex = stored_hash.split("$", 2)
        if alg != "pbkdf2_sha256":
            return False
        dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 120_000)
        return hmac.compare_digest(dk.hex(), digest_hex)
    except Exception:
        return False
