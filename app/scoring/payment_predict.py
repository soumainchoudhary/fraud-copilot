"""Real-world payment fraud scoring, TreeSHAP attribution, policy decisioning, and auto-case orchestration."""
from __future__ import annotations

import time
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import structlog
import xgboost as xgb
from fastapi import HTTPException, status

from app.config import get_settings
from app.models.schemas import (
    PaymentBatchScoreResponse,
    PaymentScoreRequest,
    PaymentScoreResponse,
    RiskFactor,
)
from app.scoring.drift import payment_drift_monitor
from app.scoring.policy import evaluate_payment_policy
from app.scoring.shadow import shadow_engine
from app.scoring.velocity import PAYMENT_FEATURE_NAMES, velocity_engine

logger = structlog.get_logger(__name__)

_payment_artifact: dict[str, Any] | None = None

PAYMENT_FEATURE_DESCRIPTIONS: dict[str, str] = {
    "amount": "Raw transaction monetary value",
    "log_amount": "Log-scaled transaction amount relative to typical rails",
    "hour_sin": "Diurnal time-of-day harmonic (sin component)",
    "hour_cos": "Diurnal time-of-day harmonic (cos component)",
    "is_night_txn": "Late-night activity window (23:00–05:00 UTC)",
    "txns_1h": "1-hour transaction burst count for this account",
    "txns_24h": "24-hour cumulative transaction count for this account",
    "amount_sum_1h": "1-hour cumulative spend volume",
    "amount_sum_24h": "24-hour cumulative spend volume",
    "amount_ratio_vs_avg": "Transaction size multiplier vs account historical average",
    "unique_devices_7d": "Distinct device fingerprints seen in 7-day window",
    "unique_ips_7d": "Distinct IP addresses seen in 7-day window",
    "unique_recipients_24h": "Distinct recipients / merchants in 24 hours (fan-out signal)",
    "is_new_device": "Previously unseen device fingerprint for this account",
    "is_new_ip": "Previously unseen IP address for this account",
    "is_new_recipient": "First-time transfer to this counterparty/merchant",
    "time_since_last_txn_sec": "Seconds elapsed since prior account transaction",
    "geo_velocity_kmh": "Implied travel speed (km/h) between consecutive transaction geolocations",
    "mcc_risk_weight": "Merchant category inherent fraud risk prior",
    "rail_risk_weight": "Payment rail risk profile (UPI / WIRE / IMPS / CARD)",
}


def load_payment_model(path: str | Path | None = None) -> dict[str, Any]:
    """Load and cache the trained payment XGBoost v2 artifact, calibrating Drift & Shadow engines."""
    global _payment_artifact
    if _payment_artifact is not None:
        return _payment_artifact

    settings = get_settings()
    model_path = Path(path or settings.payment_model_path)
    if not model_path.exists():
        raise FileNotFoundError(
            f"Payment model not found at {model_path}. Run 'python -m app.scoring.payment_train' first."
        )

    from app.scoring.integrity import verify_artifact_sha256

    verify_artifact_sha256(model_path, settings.payment_model_sha256)
    _payment_artifact = joblib.load(model_path)

    # Calibrate isolated Payment DriftMonitor with real training baseline quantiles
    baseline = _payment_artifact.get("baseline_distributions")
    if isinstance(baseline, dict) and baseline:
        payment_drift_monitor.load_baseline(baseline)

    # Calibrate ShadowScoringEngine with real trained Challenger pipeline
    challenger = _payment_artifact.get("challenger")
    if challenger is not None:
        shadow_engine.set_trained_challenger(
            challenger,
            version=_payment_artifact.get("challenger_version", "payment-lr-challenger-v2"),
            threshold=float(_payment_artifact.get("challenger_threshold", 0.5)),
            feature_names=_payment_artifact.get("feature_names", PAYMENT_FEATURE_NAMES),
        )

    logger.info(
        "payment_model_loaded",
        path=str(model_path),
        model_name=_payment_artifact.get("model_name"),
        threshold=_payment_artifact.get("threshold"),
    )
    return _payment_artifact


def _explain_payment_treeshap(
    model: Any,
    X_mat: np.ndarray,
    feature_names: list[str],
    top_n: int = 5,
) -> list[list[RiskFactor]]:
    """Compute exact TreeSHAP attributions for payment features."""
    n_rows = X_mat.shape[0]
    contribs: np.ndarray | None = None

    if hasattr(model, "get_booster"):
        try:
            dmat = xgb.DMatrix(X_mat, feature_names=feature_names)
            shap_vals = model.get_booster().predict(dmat, pred_contribs=True)
            contribs = shap_vals[:, :-1]
        except Exception:
            contribs = None

    if contribs is None and hasattr(model, "coef_"):
        contribs = X_mat * model.coef_[0]

    if contribs is None:
        return [[] for _ in range(n_rows)]

    results: list[list[RiskFactor]] = []
    for i in range(n_rows):
        row = contribs[i]
        paired = [(feature_names[j], float(row[j])) for j in range(len(feature_names))]
        paired.sort(key=lambda x: abs(x[1]), reverse=True)
        factors: list[RiskFactor] = []
        for fname, val in paired[:top_n]:
            factors.append(
                RiskFactor(
                    feature=fname,
                    contribution=round(val, 4),
                    direction="risk_increasing" if val > 0 else "risk_decreasing",
                    description=PAYMENT_FEATURE_DESCRIPTIONS.get(fname, f"Payment feature {fname}"),
                )
            )
        results.append(factors)
    return results


def score_payment_transaction(
    req: PaymentScoreRequest,
    auto_persist_case: bool = True,
) -> PaymentScoreResponse:
    """End-to-end stateful velocity -> XGBoost -> TreeSHAP -> policy -> auto-case -> graph/RAG."""
    start = time.perf_counter()
    settings = get_settings()

    try:
        artifact = load_payment_model()
    except FileNotFoundError as e:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=str(e),
        )

    model = artifact["model"]
    feature_names = artifact.get("feature_names", PAYMENT_FEATURE_NAMES)
    threshold = float(artifact.get("threshold", settings.block_threshold))

    # 1. Compute real stateful velocity, device novelty, and geo-travel features without promoting unknown devices yet
    feat_dict = velocity_engine.compute_and_record(req, record=False)
    X_vec = np.array([[feat_dict[f] for f in feature_names]], dtype=np.float64)

    # 2. XGBoost inference & TreeSHAP attribution
    proba = float(model.predict_proba(X_vec)[0, 1])
    risk_factors = _explain_payment_treeshap(model, X_vec, feature_names, top_n=5)[0]

    # 3. Record live telemetry for isolated Payment DriftMonitor and async Shadow Challenger
    payment_drift_monitor.record_inference(feat_dict)
    shadow_engine.score_payment_challenger_async(req.transaction_id, X_vec, proba, proba >= threshold)

    # 4. Evaluate Decision Policy (ML + Velocity Guardrails + Live Entity Graph Mule-Hub Check)
    decision, triggered_rules = evaluate_payment_policy(req, proba, feat_dict)
    flagged = decision in ("BLOCK_AND_CASE", "CHALLENGE_STEP_UP")

    # Record event in velocity window; ONLY promote device/IP/recipient to known trusted sets if APPROVED
    velocity_engine.record_transaction(req, trust_entities=(decision == "APPROVE"))

    # 5. Close the loop: auto-create case, update NetworkX graph, BM25, and ChromaDB on BLOCK_AND_CASE
    created_case_id: str | None = None
    if auto_persist_case and req.auto_create_case and decision == "BLOCK_AND_CASE":
        created_case_id = _create_case_and_sync_indexes(
            req=req,
            risk_score=proba,
            decision=decision,
            triggered_rules=triggered_rules,
            risk_factors=risk_factors,
            features=feat_dict,
        )

    latency_ms = (time.perf_counter() - start) * 1000.0
    logger.info(
        "payment_transaction_scored",
        transaction_id=req.transaction_id,
        risk_score=round(proba, 4),
        decision=decision,
        triggered_rules=triggered_rules,
        created_case_id=created_case_id,
        latency_ms=round(latency_ms, 2),
    )

    return PaymentScoreResponse(
        transaction_id=req.transaction_id,
        risk_score=round(proba, 6),
        decision=decision,
        flagged=flagged,
        threshold=round(threshold, 6),
        model_version=settings.payment_model_version,
        triggered_rules=triggered_rules,
        velocity_features=feat_dict,
        risk_factors=risk_factors,
        created_case_id=created_case_id,
    )


def score_payment_batch(requests: list[PaymentScoreRequest]) -> PaymentBatchScoreResponse:
    """Process a batch of payment transactions sequentially for stateful velocity ordering, vectorized XGBoost scoring."""
    start = time.perf_counter()
    settings = get_settings()

    try:
        artifact = load_payment_model()
    except FileNotFoundError as e:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=str(e))

    model = artifact["model"]
    feature_names = artifact.get("feature_names", PAYMENT_FEATURE_NAMES)
    threshold = float(artifact.get("threshold", settings.block_threshold))

    feat_dicts: list[dict[str, float]] = []
    results: list[PaymentScoreResponse] = []
    cases_created: list[str] = []
    total_blocked = 0
    total_challenged = 0

    for req in requests:
        fd = velocity_engine.compute_and_record(req, record=False)
        X_vec = np.array([[fd[f] for f in feature_names]], dtype=np.float64)
        proba = float(model.predict_proba(X_vec)[0, 1])
        factors = _explain_payment_treeshap(model, X_vec, feature_names, top_n=5)[0]

        payment_drift_monitor.record_inference(fd)
        decision, rules = evaluate_payment_policy(req, proba, fd)
        velocity_engine.record_transaction(req, trust_entities=(decision == "APPROVE"))

        flagged = decision in ("BLOCK_AND_CASE", "CHALLENGE_STEP_UP")
        if decision == "BLOCK_AND_CASE":
            total_blocked += 1
        elif decision == "CHALLENGE_STEP_UP":
            total_challenged += 1

        created_case_id = None
        if req.auto_create_case and decision == "BLOCK_AND_CASE":
            created_case_id = _create_case_and_sync_indexes(
                req=req,
                risk_score=proba,
                decision=decision,
                triggered_rules=rules,
                risk_factors=factors,
                features=fd,
            )
            if created_case_id:
                cases_created.append(created_case_id)

        feat_dicts.append(fd)
        results.append(
            PaymentScoreResponse(
                transaction_id=req.transaction_id,
                risk_score=round(proba, 6),
                decision=decision,
                flagged=flagged,
                threshold=round(threshold, 6),
                model_version=settings.payment_model_version,
                triggered_rules=rules,
                velocity_features=fd,
                risk_factors=factors,
                created_case_id=created_case_id,
            )
        )

    if requests:
        first_vec = np.array([[feat_dicts[0][f] for f in feature_names]], dtype=np.float64)
        shadow_engine.score_payment_challenger_async(
            requests[0].transaction_id,
            first_vec,
            float(results[0].risk_score),
            float(results[0].risk_score) >= threshold,
        )

    latency_ms = (time.perf_counter() - start) * 1000.0
    return PaymentBatchScoreResponse(
        total_processed=len(requests),
        total_blocked=total_blocked,
        total_challenged=total_challenged,
        cases_created=cases_created,
        total_latency_ms=round(latency_ms, 2),
        results=results,
    )


def _create_case_and_sync_indexes(
    req: PaymentScoreRequest,
    risk_score: float,
    decision: str,
    triggered_rules: list[str],
    risk_factors: list[RiskFactor],
    features: dict[str, float],
) -> str | None:
    """Persist an automated case alert and incrementally sync NetworkX graph, BM25, and ChromaDB."""
    try:
        from app.db.repository import repository
        from app.graph.graph_service import get_graph_service
        from app.rag.hybrid_retriever import refresh_bm25_index
        from app.rag.ingest import ingest_cases

        top_drivers = ", ".join(f"{rf.feature} ({rf.contribution:+.2f})" for rf in risk_factors[:3])
        rules_str = ", ".join(triggered_rules) if triggered_rules else "ML_THRESHOLD_EXCEEDED"
        complaint = (
            f"Automated {decision} alert on {req.payment_rail} payment of {req.currency} {req.amount:,.2f} "
            f"from account {req.account_number} to {req.counterparty_id} ({req.merchant_category}). "
            f"Device: {req.device_id}, IP: {req.ip_address}."
        )
        notes = (
            f"Triggered Policy Rules: {rules_str}. "
            f"Top TreeSHAP Drivers: {top_drivers}. "
            f"1h Velocity: {int(features.get('txns_1h', 1))} txns / {features.get('amount_sum_1h', req.amount):,.2f}, "
            f"Geo Speed: {features.get('geo_velocity_kmh', 0.0):.1f} km/h."
        )

        entity = repository.create_case_from_alert(
            transaction_id=req.transaction_id,
            account_number=req.account_number,
            account_holder=req.account_holder,
            counterparty_id=req.counterparty_id,
            amount=req.amount,
            risk_score=risk_score,
            device_id=req.device_id,
            ip_address=req.ip_address,
            complaint_text=complaint,
            investigator_notes=notes,
            tenant_id=req.tenant_id,
            tags=["auto_alert", req.payment_rail.lower(), req.merchant_category.lower(), *triggered_rules],
            features_snapshot=features,
        )
        case_dict = entity.to_dict()

        # Update NetworkX entity graph incrementally
        get_graph_service().add_case_to_graph(case_dict)

        # Update BM25 sparse index for default tenant
        if req.tenant_id == "default":
            refresh_bm25_index(repository.get_all_active_cases_dict(tenant_id="default"))

        # Upsert into ChromaDB vector store incrementally
        try:
            ingest_cases(cases=[case_dict])
        except Exception as e:
            logger.debug("incremental_chroma_upsert_skipped", error=str(e))

        return entity.case_id
    except Exception as e:
        logger.error("auto_case_creation_failed", error=str(e), transaction_id=req.transaction_id)
        return None
