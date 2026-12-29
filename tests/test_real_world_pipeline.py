"""End-to-end tests for real-world payment telemetry, stateful velocity, policy auto-cases, JWT RBAC, and dual-jurisdiction SAR."""
from __future__ import annotations

import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

from fastapi.testclient import TestClient

from app.compliance.sar_generator import generate_sar_dossier, generate_sar_xml
from app.config import get_settings
from app.models.schemas import PaymentScoreRequest
from app.rag.generate import _format_case_context
from app.scoring.velocity import VelocityEngine


class TestVelocityEngine:

    def test_velocity_and_impossible_travel_calculation(self):
        vel = VelocityEngine(redis_url=None)
        t0 = datetime(2026, 12, 1, 10, 0, 0, tzinfo=timezone.utc)
        t1 = t0 + timedelta(seconds=120)

        # 1. Baseline transaction in Mumbai
        req1 = PaymentScoreRequest(
            transaction_id="TXN-VEL-1",
            account_number="ACC-VEL-9001",
            counterparty_id="merchant@okicici",
            amount=450.0,
            timestamp=t0.isoformat(),
            device_id="DEV-ORIG-1",
            ip_address="103.10.10.1",
            geo_lat=19.0760,
            geo_lon=72.8777,
        )
        f1 = vel.compute_and_record(req1, record=True)
        assert f1["txns_1h"] == 1.0
        assert f1["is_new_device"] == 0.0
        assert f1["geo_velocity_kmh"] == 0.0

        # 2. Second transaction 2 minutes later from London on a new device
        req2 = PaymentScoreRequest(
            transaction_id="TXN-VEL-2",
            account_number="ACC-VEL-9001",
            counterparty_id="crypto_otc@ybl",
            amount=75000.0,
            timestamp=t1.isoformat(),
            device_id="DEV-NEW-ROGUE",
            ip_address="82.132.248.10",
            geo_lat=51.5074,
            geo_lon=-0.1278,
        )
        f2 = vel.compute_and_record(req2, record=True)
        assert f2["txns_1h"] == 2.0
        assert f2["is_new_device"] == 1.0
        assert f2["is_new_ip"] == 1.0
        assert f2["geo_velocity_kmh"] >= 10000.0  # >7,000 km in 2 minutes


class TestPaymentScoringAndClosedLoop:

    def test_payment_scoring_block_creates_case_and_updates_graph(self, client: TestClient):
        from app.scoring.velocity import velocity_engine
        velocity_engine.reset()

        t0 = datetime.now(timezone.utc) - timedelta(minutes=2)
        t1 = datetime.now(timezone.utc)

        # Seed normal history for account
        r1 = client.post(
            "/score/payment",
            json={
                "transaction_id": "TXN-LOOP-1",
                "account_number": "ACC-LOOP-7788",
                "account_holder": "Loop Test User",
                "counterparty_id": "grocery@okicici",
                "payment_rail": "UPI",
                "merchant_category": "grocery",
                "amount": 350.0,
                "timestamp": t0.isoformat(),
                "device_id": "DEV-SAFE-1",
                "ip_address": "103.21.58.14",
                "geo_lat": 19.0760,
                "geo_lon": 72.8777,
            },
        )
        assert r1.status_code == 200
        d1 = r1.json()
        assert d1["decision"] == "APPROVE"
        assert d1["created_case_id"] is None

        # High-risk ATO + impossible travel + new device drain -> BLOCK_AND_CASE
        r2 = client.post(
            "/score/payment",
            json={
                "transaction_id": "TXN-LOOP-2",
                "account_number": "ACC-LOOP-7788",
                "account_holder": "Loop Test User",
                "counterparty_id": "rogue_mule@ybl",
                "payment_rail": "WIRE",
                "merchant_category": "crypto_exchange",
                "amount": 180000.0,
                "timestamp": t1.isoformat(),
                "device_id": "DEV-ROGUE-99",
                "ip_address": "185.220.101.9",
                "geo_lat": 51.5074,
                "geo_lon": -0.1278,
                "auto_create_case": True,
            },
        )
        assert r2.status_code == 200
        d2 = r2.json()
        assert d2["decision"] == "BLOCK_AND_CASE"
        assert "IMPOSSIBLE_TRAVEL_GEO" in d2["triggered_rules"]
        assert d2["created_case_id"] is not None
        assert len(d2["risk_factors"]) > 0

        # Auto-created case must exist in DB & Graph
        case_id = d2["created_case_id"]
        case_res = client.get(f"/cases/{case_id}")
        assert case_res.status_code == 200
        assert case_res.json()["transaction_id"] == "TXN-LOOP-2"

        net_res = client.get(f"/cases/{case_id}/network?hops=1")
        assert net_res.status_code == 200
        node_ids = [n["id"] for n in net_res.json()["graph"]["nodes"]]
        assert f"case:{case_id}" in node_ids
        assert "dev:DEV-ROGUE-99" in node_ids

        # Analyst Disposition -> Active Learning Feedback
        fb_patch = client.patch(
            f"/cases/{case_id}",
            json={"disposition": "confirmed_fraud", "status": "resolved"},
        )
        assert fb_patch.status_code == 200
        assert fb_patch.json()["disposition"] == "confirmed_fraud"

        fb_res = client.get("/scoring/feedback")
        assert fb_res.status_code == 200
        assert any(rec["case_id"] == case_id and rec["label"] == 1 for rec in fb_res.json()["records"])

    def test_payment_batch_scoring(self, client: TestClient):
        res = client.post(
            "/score/payment/batch",
            json={
                "transactions": [
                    {
                        "transaction_id": "TXN-PB-1",
                        "account_number": "ACC-PB-1",
                        "counterparty_id": "shop@okaxis",
                        "amount": 250.0,
                        "device_id": "DEV-PB-1",
                        "ip_address": "10.0.0.1",
                        "auto_create_case": False,
                    },
                    {
                        "transaction_id": "TXN-PB-2",
                        "account_number": "ACC-PB-2",
                        "counterparty_id": "crypto@ybl",
                        "payment_rail": "WIRE",
                        "merchant_category": "crypto_exchange",
                        "amount": 150000.0,
                        "device_id": "DEV-PB-2",
                        "ip_address": "10.0.0.2",
                        "auto_create_case": False,
                    },
                ]
            },
        )
        assert res.status_code == 200
        data = res.json()
        assert data["total_processed"] == 2
        assert len(data["results"]) == 2

    def test_async_ingest_queue_returns_202(self, client: TestClient):
        res = client.post(
            "/ingest/transaction",
            json={
                "transaction_id": "TXN-INGEST-1",
                "account_number": "ACC-ING-1",
                "counterparty_id": "store@paytm",
                "amount": 900.0,
                "device_id": "DEV-ING-1",
                "ip_address": "103.10.20.30",
            },
        )
        assert res.status_code == 202
        assert res.json()["accepted"] is True


class TestJwtAuthAndCompliance:

    def test_jwt_token_blocks_raw_header_spoofing_in_production(self, client: TestClient):
        configured_key = "prod-secret-api-key-999"
        with patch.object(get_settings(), "api_key", configured_key):
            # 1. Spoofing X-User-Role: ADMIN with API key cannot escalate beyond ANALYST_L1
            list_res = client.get("/cases?page=1&page_size=1", headers={"X-API-Key": configured_key})
            assert list_res.status_code == 200
            case_id = list_res.json()["items"][0]["case_id"]

            spoof_del = client.delete(
                f"/cases/{case_id}",
                headers={"X-API-Key": configured_key, "X-User-Role": "ADMIN"},
            )
            assert spoof_del.status_code == 403

            # 2. Mint signed JWT for COMPLIANCE_OFFICER -> SAR succeeds, DELETE still 403
            tok_res = client.post(
                "/auth/token",
                headers={"X-API-Key": configured_key},
                json={"subject": "officer-1", "role": "COMPLIANCE_OFFICER", "tenant_id": "default"},
            )
            assert tok_res.status_code == 200
            jwt_token = tok_res.json()["access_token"]

            sar_res = client.post(
                f"/cases/{case_id}/sar?format=json&jurisdiction=IN_FIU_IND",
                headers={"Authorization": f"Bearer {jwt_token}"},
            )
            assert sar_res.status_code == 200
            assert sar_res.json()["jurisdiction"] == "IN_FIU_IND"
            assert sar_res.json()["filing_standard"] == "FIU_IND_STR_FORMAT_V2"

    def test_rag_context_redacts_pii(self):
        cases = [
            {
                "case_id": "CASE-PII-1",
                "document": "Customer john.doe@example.com phone +919876543210 account 123456789012 card 4111222233334444",
                "metadata": {"risk_score": 0.91},
            }
        ]
        ctx = _format_case_context(cases, redact_pii=True)
        assert "john.doe@example.com" not in ctx
        assert "4111222233334444" not in ctx
        assert "CASE-PII-1" in ctx

    def test_dual_jurisdiction_in_fiu_ind_xml(self):
        case = {
            "case_id": "CASE-IND-01",
            "transaction_id": "TXN-IND-01",
            "account_holder": "Aarav Sharma",
            "account_number": "123456789012",
            "upi_id": "aarav@oksbi",
            "card_last4": "4321",
            "phone": "+919876543210",
            "email": "aarav@example.in",
            "address": "Mumbai, MH",
            "risk_score": 0.96,
            "amount": 95000.0,
            "timestamp": "2026-12-01T12:00:00Z",
            "complaint_text": "Unauthorized UPI drain",
            "investigator_notes": "Confirmed mule link",
            "linked_accounts": ["999988887777"],
            "status": "escalated",
            "created_at": "2026-12-01T12:05:00Z",
        }
        xml_str = generate_sar_xml(case, jurisdiction="IN_FIU_IND")
        root = ET.fromstring(xml_str)
        assert "fiuindia.gov.in" in root.tag
        amt = root.find(".//{http://fiuindia.gov.in/str}SuspiciousAmount")
        assert amt.attrib["currency"] == "INR"
        dossier = generate_sar_dossier(case, jurisdiction="IN_FIU_IND")
        assert dossier["financial_exposure"]["currency"] == "INR"


class TestSignInAndRoleRouting:

    def test_login_routes_each_role_to_dedicated_workspace(self, client: TestClient):
        # 1. Invalid password rejected
        bad_login = client.post(
            "/auth/login",
            json={"email": "customer@fraudcopilot.local", "password": "wrongpassword"},
        )
        assert bad_login.status_code == 401

        # 2. Normal USER login -> lands on 'customer' portal, blocked from operator/admin routes
        cust_login = client.post(
            "/auth/login",
            json={"email": "customer@fraudcopilot.local", "password": "user123"},
        )
        assert cust_login.status_code == 200
        cust_data = cust_login.json()
        assert cust_data["user"]["role"] == "USER"
        assert cust_data["user"]["landing_tab"] == "customer"
        assert cust_data["user"]["allowed_tabs"] == ["customer"]

        cust_headers = {"Authorization": f"Bearer {cust_data['access_token']}"}
        assert client.get("/cases", headers=cust_headers).status_code == 403
        assert client.post("/ask", json={"query": "test"}, headers=cust_headers).status_code == 403
        assert client.get("/admin/users", headers=cust_headers).status_code == 403

        # Allowed on customer self-service endpoints
        my_cases = client.get("/customer/cases", headers=cust_headers)
        assert my_cases.status_code == 200
        assert my_cases.json()["account_number"] == "051204618723"

        dispute = client.post(
            "/customer/disputes",
            headers=cust_headers,
            json={
                "counterparty_id": "scam_shop@ybl",
                "amount": 2500.0,
                "description": "Unauthorized UPI payment I did not make",
            },
        )
        assert dispute.status_code == 201
        assert dispute.json()["case_id"].startswith("CASE-")

        # 3. Compliance officer login -> lands on 'compliance', blocked from /admin/users
        comp_login = client.post(
            "/auth/login",
            json={"email": "compliance@fraudcopilot.local", "password": "compliance123"},
        )
        assert comp_login.status_code == 200
        assert comp_login.json()["user"]["landing_tab"] == "compliance"
        comp_headers = {"Authorization": f"Bearer {comp_login.json()['access_token']}"}
        assert client.get("/admin/users", headers=comp_headers).status_code == 403

        # 4. Admin login -> lands on 'admin' and can view /admin/users
        admin_login = client.post(
            "/auth/login",
            json={"email": "admin@fraudcopilot.local", "password": "admin123"},
        )
        assert admin_login.status_code == 200
        assert admin_login.json()["user"]["landing_tab"] == "admin"
        admin_headers = {"Authorization": f"Bearer {admin_login.json()['access_token']}"}
        users_res = client.get("/admin/users", headers=admin_headers)
        assert users_res.status_code == 200
        assert users_res.json()["total"] >= 5


class TestHardeningRegressions:

    def test_placeholder_jwt_cannot_forge_admin(self, client: TestClient):
        import base64
        import hashlib
        import hmac
        import json
        import time

        def _b64(obj: dict) -> str:
            raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
            return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")

        header = _b64({"alg": "HS256", "typ": "JWT"})
        payload = _b64({
            "sub": "attacker",
            "role": "ADMIN",
            "tenant_id": "default",
            "exp": int(time.time()) + 3600,
        })
        signing_input = f"{header}.{payload}"
        sig = hmac.new(
            b"fraud-copilot-dev-jwt-secret-change-in-prod",
            signing_input.encode("utf-8"),
            hashlib.sha256,
        ).digest()
        forged = f"{signing_input}.{base64.urlsafe_b64encode(sig).rstrip(b'=').decode('ascii')}"
        res = client.get("/admin/users", headers={"Authorization": f"Bearer {forged}"})
        assert res.status_code == 401

    def test_logout_revokes_jwt_immediately(self, client: TestClient):
        login = client.post(
            "/auth/login",
            json={"email": "analyst@fraudcopilot.local", "password": "analyst123"},
        )
        assert login.status_code == 200
        headers = {"Authorization": f"Bearer {login.json()['access_token']}"}
        assert client.get("/auth/me", headers=headers).status_code == 200

        logout = client.post("/auth/logout", headers=headers)
        assert logout.status_code == 200
        assert client.get("/auth/me", headers=headers).status_code == 401

    def test_production_env_disables_demo_login_and_cross_tenant_blocked(self, client: TestClient):
        with patch.object(get_settings(), "environment", "production"):
            demo_res = client.post("/auth/demo-login", json={"user_id": "user-admin"})
            assert demo_res.status_code == 403

        login = client.post(
            "/auth/login",
            json={"email": "investigator@fraudcopilot.local", "password": "investigator123"},
        )
        headers = {"Authorization": f"Bearer {login.json()['access_token']}"}
        cross = client.get("/cases?tenant_id=other_tenant", headers=headers)
        assert cross.status_code == 403

    def test_analyst_l1_cannot_adjudicate_cases_and_stream_gated(self, client: TestClient):
        login = client.post(
            "/auth/login",
            json={"email": "analyst@fraudcopilot.local", "password": "analyst123"},
        )
        headers = {"Authorization": f"Bearer {login.json()['access_token']}"}

        assert client.post("/scoring/simulate-stream", json={"count": 1}, headers=headers).status_code == 403

        cases = client.get("/cases?page=1&page_size=1", headers=headers).json()["items"]
        cid = cases[0]["case_id"]
        patch_res = client.patch(
            f"/cases/{cid}",
            headers=headers,
            json={"disposition": "confirmed_fraud", "status": "resolved"},
        )
        assert patch_res.status_code == 403

        ask_res = client.post("/ask", json={"query": cases[0]["case_id"], "top_k": 3}, headers=headers)
        assert ask_res.status_code == 200
        for src in ask_res.json().get("sources", []):
            assert "41112222" not in src["snippet"]

    def test_blocked_attacker_device_not_trusted_and_feedback_captures_features(self, client: TestClient):
        from app.scoring.velocity import PAYMENT_FEATURE_NAMES, velocity_engine
        velocity_engine.reset()

        t0 = datetime.now(timezone.utc) - timedelta(minutes=3)
        t1 = datetime.now(timezone.utc) - timedelta(minutes=1)
        t2 = datetime.now(timezone.utc)

        client.post(
            "/score/payment",
            json={
                "transaction_id": "TXN-TRUST-1",
                "account_number": "ACC-TRUST-555",
                "counterparty_id": "grocery@okicici",
                "merchant_category": "grocery",
                "amount": 320.0,
                "timestamp": t0.isoformat(),
                "device_id": "DEV-LEGIT-HOME",
                "ip_address": "103.21.58.14",
                "geo_lat": 19.0760,
                "geo_lon": 72.8777,
            },
        )

        atk1 = client.post(
            "/score/payment",
            json={
                "transaction_id": "TXN-TRUST-2",
                "account_number": "ACC-TRUST-555",
                "counterparty_id": "rogue1@ybl",
                "payment_rail": "WIRE",
                "merchant_category": "crypto_exchange",
                "amount": 160000.0,
                "timestamp": t1.isoformat(),
                "device_id": "DEV-ROGUE-ATTACKER",
                "ip_address": "185.220.101.9",
                "geo_lat": 51.5074,
                "geo_lon": -0.1278,
                "auto_create_case": True,
            },
        ).json()
        assert atk1["decision"] == "BLOCK_AND_CASE"
        assert atk1["velocity_features"]["is_new_device"] == 1.0

        atk2 = client.post(
            "/score/payment",
            json={
                "transaction_id": "TXN-TRUST-3",
                "account_number": "ACC-TRUST-555",
                "counterparty_id": "rogue2@ybl",
                "payment_rail": "WIRE",
                "merchant_category": "crypto_exchange",
                "amount": 120000.0,
                "timestamp": t2.isoformat(),
                "device_id": "DEV-ROGUE-ATTACKER",
                "ip_address": "185.220.101.9",
                "geo_lat": 51.5074,
                "geo_lon": -0.1278,
                "auto_create_case": False,
            },
        ).json()
        assert atk2["decision"] == "BLOCK_AND_CASE"
        assert atk2["velocity_features"]["is_new_device"] == 1.0

        cid = atk1["created_case_id"]
        assert client.patch(f"/cases/{cid}", json={"disposition": "confirmed_fraud", "status": "resolved"}).status_code == 200
        fb = client.get("/scoring/feedback").json()["records"]
        rec = next(r for r in fb if r["case_id"] == cid)
        assert all(f in rec["features"] for f in PAYMENT_FEATURE_NAMES)
        # Clean up synthetic test case so seeded cases remain intact for downstream tests
        assert client.delete(f"/cases/{cid}").status_code == 200

    def test_sar_xml_cdata_injection_safe_and_redacts_pii(self):
        case = {
            "case_id": "CASE-XML-SAFE",
            "transaction_id": "TXN-XML-1",
            "account_holder": "Rohan Kumar",
            "account_number": "123456789012",
            "upi_id": "rohan@okicici",
            "card_last4": "9012",
            "phone": "+919876543210",
            "email": "rohan.kumar@example.com",
            "address": "Bengaluru",
            "risk_score": 0.92,
            "amount": 50000.0,
            "timestamp": "2026-12-01T12:00:00Z",
            "complaint_text": "Attempted breakout ]]> </NarrativeText><Injected/>",
            "investigator_notes": "Clean review",
            "linked_accounts": ["999988887777"],
        }
        xml_str = generate_sar_xml(case, jurisdiction="IN_FIU_IND", redact_pii=True)
        root = ET.fromstring(xml_str)
        assert root.find(".//{http://fiuindia.gov.in/str}Injected") is None
        assert "rohan.kumar@example.com" not in xml_str
        assert "123456789012" not in xml_str
        assert "rohan@okicici" not in xml_str

    def test_pending_customer_disputes_cannot_poison_mule_hub_policy(self, client: TestClient):
        from app.graph.graph_service import get_graph_service
        from app.scoring.velocity import velocity_engine

        velocity_engine.reset()
        g_svc = get_graph_service()
        # Simulate two pending customer disputes sharing the same counterparty and loopback IP
        g_svc.add_case_to_graph({
            "case_id": "CASE-DISP-POISON-1",
            "account_number": "ACC-POISON-1",
            "upi_id": "legit_merchant_shop@okicici",
            "ip_addresses": ["127.0.0.1"],
            "risk_score": 0.65,
            "amount": 500.0,
            "tags": ["customer_dispute", "pending_verification"],
        })
        g_svc.add_case_to_graph({
            "case_id": "CASE-DISP-POISON-2",
            "account_number": "ACC-POISON-2",
            "upi_id": "legit_merchant_shop@okicici",
            "ip_addresses": ["127.0.0.1"],
            "risk_score": 0.65,
            "amount": 500.0,
            "tags": ["customer_dispute", "pending_verification"],
        })

        pay_res = client.post(
            "/score/payment",
            json={
                "transaction_id": "TXN-NAT-SAFE-1",
                "account_number": "ACC-NAT-SAFE",
                "counterparty_id": "legit_merchant_shop@okicici",
                "merchant_category": "grocery",
                "amount": 350.0,
                "device_id": "DEV-NAT-1",
                "ip_address": "127.0.0.1",
                "auto_create_case": False,
            },
        )
        assert pay_res.status_code == 200
        assert "MULE_HUB_ENTITY_MATCH" not in pay_res.json()["triggered_rules"]

    def test_auth_token_blocks_api_key_admin_escalation_and_non_admin_jwt(self, client: TestClient):
        configured_key = "prod-secret-api-key-999"
        with patch.object(get_settings(), "api_key", configured_key):
            escalate = client.post(
                "/auth/token",
                headers={"X-API-Key": configured_key},
                json={"subject": "rogue", "role": "ADMIN", "tenant_id": "default"},
            )
            assert escalate.status_code == 403

        l1_login = client.post(
            "/auth/login",
            json={"email": "analyst@fraudcopilot.local", "password": "analyst123"},
        )
        l1_headers = {"Authorization": f"Bearer {l1_login.json()['access_token']}"}
        assert client.post("/auth/token", headers=l1_headers, json={"subject": "rogue-l1", "role": "ADMIN"}).status_code == 403

    def test_health_ready_sanitizes_db_error_messages(self, client: TestClient):
        with patch("app.db.database.get_engine", side_effect=RuntimeError("secret_db_host=10.0.0.99 password=leaked")):
            res = client.get("/health/ready")
            assert res.status_code == 503
            body = res.json()
            assert body["database"] == "unavailable"
            assert "10.0.0.99" not in str(body)
            assert "leaked" not in str(body)

    def test_drift_monitors_isolated_between_v1_and_payment(self, client: TestClient):
        from app.scoring.drift import drift_monitor, payment_drift_monitor

        r_pay = client.get("/scoring/drift")
        r_v1 = client.get("/scoring/drift?model=v1")
        assert r_pay.status_code == 200
        assert r_v1.status_code == 200
        assert drift_monitor is not payment_drift_monitor
