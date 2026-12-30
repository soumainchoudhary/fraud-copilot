"""Tests verifying P1 hardening: RBAC restrictions, metrics auth, readiness, legal & DSAR."""
from __future__ import annotations

from unittest.mock import patch

from fastapi.testclient import TestClient

from app.config import Settings
from app.main import app
from app.security.auth import create_access_token


def test_legal_endpoints_public():
    client = TestClient(app)
    terms = client.get("/legal/terms")
    assert terms.status_code == 200
    assert terms.json()["document"] == "Terms of Service"

    privacy = client.get("/legal/privacy")
    assert privacy.status_code == 200
    assert "dsar_endpoints" in privacy.json()


def test_customer_dsar_export_and_deletion_request():
    client = TestClient(app)
    token = create_access_token(
        sub="user-customer",
        role="USER",
        tenant_id="default",
        extra_claims={"account_number": "051204618723", "display_name": "Jackson Clark"},
    )
    headers = {"Authorization": f"Bearer {token}"}

    exp = client.get("/customer/data-export", headers=headers)
    assert exp.status_code == 200
    assert exp.json()["export_type"] == "DSAR_PERSONAL_DATA_EXPORT"
    assert exp.json()["account_number"] == "051204618723"

    del_req = client.post("/customer/data-deletion-request", headers=headers)
    assert del_req.status_code == 202
    assert del_req.json()["status"] == "accepted_for_compliance_review"


def test_analyst_l1_blocked_from_mlops_endpoints():
    client = TestClient(app)
    token = create_access_token(sub="l1-test", role="ANALYST_L1", tenant_id="default")
    headers = {"Authorization": f"Bearer {token}"}

    assert client.get("/scoring/drift", headers=headers).status_code == 403
    assert client.get("/scoring/shadow-metrics", headers=headers).status_code == 403
    assert client.get("/scoring/feedback", headers=headers).status_code == 403


def test_metrics_requires_auth_in_production():
    prod_settings = Settings(
        environment="production",
        api_key="prod-secret-key",
        auth_secret_key="a" * 40,
        enable_demo_login=False,
    )
    client = TestClient(app)
    with patch("app.routers.metrics.get_settings", return_value=prod_settings), \
         patch("app.security.auth.get_settings", return_value=prod_settings):
        assert client.get("/metrics").status_code == 401
        ok = client.get("/metrics", headers={"X-API-Key": "prod-secret-key"})
        assert ok.status_code == 200
        assert "fraud_scoring_latency_seconds_bucket" in ok.text


def test_readiness_reports_redis_and_chromadb():
    client = TestClient(app)
    resp = client.get("/health/ready")
    assert resp.status_code == 200
    data = resp.json()
    assert "redis" in data
    assert "chroma_db" in data
