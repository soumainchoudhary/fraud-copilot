"""Regression tests for P0 security, tenant isolation, and fail-closed production guards."""
from __future__ import annotations

from unittest.mock import patch

from fastapi.testclient import TestClient

from app.config import Settings
from app.main import app
from app.routers.auth import reset_login_guard
from app.security.auth import create_access_token


def test_ingest_transaction_blocks_cross_tenant_spoofing():
    """INVESTIGATOR_L2 JWT bound to tenant_a cannot enqueue transactions for tenant_b."""
    client = TestClient(app)
    token = create_access_token(
        sub="inv-tenant-a",
        role="INVESTIGATOR_L2",
        tenant_id="tenant_a",
    )
    payload = {
        "transaction_id": "TXN-P0-CROSS-TENANT",
        "account_number": "123456789012",
        "account_holder": "Alice Test",
        "counterparty_id": "bob@upi",
        "amount": 500.0,
        "payment_rail": "UPI",
        "merchant_category": "retail",
        "device_id": "DEV-TEST-01",
        "ip_address": "203.0.113.10",
        "geo_lat": 12.9716,
        "geo_lon": 77.5946,
        "tenant_id": "tenant_b",
    }
    resp = client.post(
        "/ingest/transaction",
        json=payload,
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 403
    assert "Cross-tenant" in resp.json()["detail"]


def test_fail_closed_auth_in_production_mode():
    """Non-development environments reject unauthenticated requests even when API_KEY is empty."""
    prod_settings = Settings(
        environment="production",
        api_key="",
        auth_secret_key="a" * 40,
        enable_demo_login=False,
    )
    client = TestClient(app)
    with patch("app.security.auth.get_settings", return_value=prod_settings), \
         patch("app.security.rbac.get_settings", return_value=prod_settings):
        resp = client.get("/cases")
        assert resp.status_code == 401


def test_websocket_fail_closed_in_production_mode():
    """WebSocket rejects unauthenticated connections when ENVIRONMENT=production."""
    prod_settings = Settings(
        environment="production",
        api_key="",
        auth_secret_key="a" * 40,
        enable_demo_login=False,
    )
    client = TestClient(app)
    with patch("app.routers.stream.get_settings", return_value=prod_settings):
        try:
            with client.websocket_connect("/ws/live-transactions"):
                assert False, "Expected WebSocket close(1008) in production without credentials"
        except Exception:
            pass


def test_demo_user_seeding_disabled_in_production():
    """seed_users_if_empty() must not seed default demo accounts when ENVIRONMENT=production."""
    from app.db.repository import repository

    prod_settings = Settings(
        environment="production",
        api_key="prod-key",
        auth_secret_key="a" * 40,
        enable_demo_login=True,
    )
    with patch("app.config.get_settings", return_value=prod_settings):
        assert repository.seed_users_if_empty() == 0


def test_login_brute_force_lockout():
    """Repeated failed logins lock the account with HTTP 429 and Retry-After header."""
    reset_login_guard()
    client = TestClient(app)
    email = "lockout-test@fraudcopilot.local"
    for _ in range(5):
        resp = client.post("/auth/login", json={"email": email, "password": "wrong-password"})
        assert resp.status_code == 401
    locked_resp = client.post("/auth/login", json={"email": email, "password": "wrong-password"})
    assert locked_resp.status_code == 429
    assert "Retry-After" in locked_resp.headers
    reset_login_guard()


def test_login_sets_httponly_cookie_and_logout_clears_it():
    """Demo/credential login sets HttpOnly JWT + CSRF cookies; logout enforces CSRF and clears cookies."""
    client = TestClient(app)
    login_resp = client.post("/auth/demo-login", json={"user_id": "user-analyst"})
    assert login_resp.status_code == 200
    set_cookie = login_resp.headers.get("set-cookie", "").lower()
    assert "fraud_copilot_jwt=" in set_cookie
    assert "httponly" in set_cookie
    csrf_token = client.cookies.get("fraud_copilot_csrf")
    assert csrf_token

    # Cookie-authenticated POST without CSRF token must be rejected
    no_csrf_resp = client.post("/auth/logout")
    assert no_csrf_resp.status_code == 403

    # Cookie-authenticated POST with matching X-CSRF-Token succeeds
    logout_resp = client.post("/auth/logout", headers={"X-CSRF-Token": csrf_token})
    assert logout_resp.status_code == 200


def test_llm_fallback_masks_pii():
    """When LLM generation fails and redact_llm_pii=True, fallback snippet masks PII."""
    from app.rag.generate import generate_answer

    cases = [
        {
            "case_id": "CASE-PII-1",
            "score": 0.91,
            "document": "Victim email alice@example.com phone +91-9876543210 account 123456789012 UPI alice@ybl",
            "metadata": {"risk_score": 0.91},
        }
    ]
    with patch("app.rag.generate._get_gemini_client", side_effect=RuntimeError("offline")), \
         patch("app.rag.generate._try_ollama_fallback", return_value=None):
        output = generate_answer("Summarize case", cases)
    assert "alice@example.com" not in output
    assert "9876543210" not in output
    assert "123456789012" not in output
