"""Regression tests for high-severity fixes H2 (tenant-scoped graph) and H4 (model SHA-256)."""
from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from app.graph.graph_service import EntityGraphService
from app.scoring.integrity import verify_artifact_sha256


def test_graph_isolates_entity_risk_scores_across_tenants():
    """Tenant B high-risk case must not mutate Tenant A's entity node risk score."""
    svc = EntityGraphService()
    svc.build_graph([
        {
            "case_id": "CASE-A",
            "tenant_id": "tenant_a",
            "account_number": "999900001111",
            "upi_id": "shared@upi",
            "risk_score": 0.15,
            "status": "open",
        },
        {
            "case_id": "CASE-B",
            "tenant_id": "tenant_b",
            "account_number": "999900001111",
            "upi_id": "shared@upi",
            "risk_score": 0.99,
            "status": "escalated",
        },
    ])
    assert svc.graph.nodes["tenant_a:acc:999900001111"]["risk_score"] == 0.15
    assert svc.graph.nodes["tenant_b:acc:999900001111"]["risk_score"] == 0.99


def test_verify_artifact_sha256_accepts_match_and_rejects_tampering(tmp_path: Path):
    """verify_artifact_sha256 passes on valid digest and raises RuntimeError on mismatch."""
    artifact = tmp_path / "model.joblib"
    payload = b"trusted-model-bytes"
    artifact.write_bytes(payload)
    valid_digest = hashlib.sha256(payload).hexdigest()

    verify_artifact_sha256(artifact, "")  # skipped when unset
    verify_artifact_sha256(artifact, valid_digest)

    with pytest.raises(RuntimeError, match="SHA-256 mismatch"):
        verify_artifact_sha256(artifact, "0" * 64)
