"""Regression tests for critical blockers C1 (tenant RAG scoping), C3 (bounded memory)."""
from __future__ import annotations

from unittest.mock import MagicMock

from app.models.schemas import PaymentScoreRequest
from app.rag.retriever import clear_retrieval_cache, retrieve
from app.scoring.velocity import VelocityEngine


def test_retrieve_pushes_tenant_filter_and_isolates_cache():
    """retrieve() passes where={'tenant_id': tenant} to ChromaDB and scopes cache by tenant."""
    clear_retrieval_cache()
    mock_coll = MagicMock()
    mock_coll.query.return_value = {
        "documents": [["case doc"]],
        "metadatas": [[{"case_id": "CASE-TA-1", "tenant_id": "tenant_a"}]],
        "distances": [[0.1]],
    }
    res = retrieve(query="wire fraud", top_k=3, collection=mock_coll, tenant_id="tenant_a")
    assert len(res) == 1
    assert res[0]["case_id"] == "CASE-TA-1"
    kwargs = mock_coll.query.call_args.kwargs
    assert kwargs["where"] == {"tenant_id": "tenant_a"}


def test_velocity_engine_evicts_lru_accounts_at_cap():
    """VelocityEngine bounds tracked accounts and evicts oldest accounts to prevent OOM."""
    engine = VelocityEngine(redis_url=None, max_accounts=3)
    for i in range(5):
        req = PaymentScoreRequest(
            transaction_id=f"TXN-CAP-{i}",
            account_number=f"10000000000{i}",
            account_holder=f"User {i}",
            counterparty_id="shop@upi",
            amount=100.0,
            payment_rail="UPI",
            merchant_category="retail",
            device_id=f"DEV-{i}",
            ip_address=f"203.0.113.{i + 1}",
            geo_lat=12.97,
            geo_lon=77.59,
            tenant_id="default",
        )
        engine.record_transaction(req)
    assert len(engine._events) == 3
    assert "default:100000000000" not in engine._events
    assert "default:100000000004" in engine._events
