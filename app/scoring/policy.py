"""Tiered fraud decision policy engine combining ML score, velocity rules, and entity graph intelligence."""
from __future__ import annotations

from typing import Literal

from app.config import get_settings
from app.graph.graph_service import EntityGraphService, get_graph_service
from app.models.schemas import PaymentScoreRequest

DecisionType = Literal["APPROVE", "CHALLENGE_STEP_UP", "BLOCK_AND_CASE"]


def evaluate_payment_policy(
    req: PaymentScoreRequest,
    ml_risk_score: float,
    features: dict[str, float],
    graph_service: EntityGraphService | None = None,
) -> tuple[DecisionType, list[str]]:
    """Combine ML risk probability, deterministic velocity rules, and entity graph mule-hub checks."""
    settings = get_settings()
    g_svc = graph_service or get_graph_service()
    triggered_rules: list[str] = []

    # 1. Deterministic Velocity & Geo Guardrails
    if features.get("geo_velocity_kmh", 0.0) >= 900.0 and features.get("time_since_last_txn_sec", 86400.0) < 7200.0:
        triggered_rules.append("IMPOSSIBLE_TRAVEL_GEO")

    if features.get("txns_1h", 1.0) >= 5.0 or features.get("amount_sum_1h", 0.0) >= 150000.0:
        triggered_rules.append("VELOCITY_BURST_1H")

    if (
        features.get("is_new_device", 0.0) >= 1.0
        and req.amount >= 25000.0
        and features.get("amount_ratio_vs_avg", 1.0) >= 4.0
    ):
        triggered_rules.append("NEW_DEVICE_HIGH_VALUE")

    if features.get("unique_recipients_24h", 1.0) >= 4.0 and req.amount >= 5000.0:
        triggered_rules.append("MULE_FAN_OUT_BURST")

    if (
        features.get("is_night_txn", 0.0) >= 1.0
        and req.amount >= 50000.0
        and features.get("mcc_risk_weight", 0.0) >= 0.7
    ):
        triggered_rules.append("HIGH_RISK_NIGHT_DRAIN")

    # 2. Live Graph Mule-Hub Check (shared verified entities across >= 2 tenant cases, excluding loopback NAT IPs)
    if g_svc.graph.number_of_nodes() > 0:
        candidate_nodes = [
            f"acc:{req.account_number}",
            f"upi:{req.counterparty_id}",
            f"acc:{req.counterparty_id}",
            f"dev:{req.device_id}",
        ]
        if req.ip_address not in ("127.0.0.1", "::1", "localhost"):
            candidate_nodes.append(f"ip:{req.ip_address}")

        for node_id in candidate_nodes:
            if g_svc.count_verified_case_neighbors(node_id, tenant_id=req.tenant_id) >= 2:
                triggered_rules.append("MULE_HUB_ENTITY_MATCH")
                break

    # 3. Tiered Decision Assignment
    severe_rules = {"IMPOSSIBLE_TRAVEL_GEO", "MULE_HUB_ENTITY_MATCH"}
    if ml_risk_score >= settings.block_threshold or any(r in severe_rules for r in triggered_rules):
        decision: DecisionType = "BLOCK_AND_CASE"
    elif ml_risk_score >= settings.challenge_threshold or len(triggered_rules) >= 1:
        decision = "CHALLENGE_STEP_UP"
    else:
        decision = "APPROVE"

    return decision, triggered_rules
