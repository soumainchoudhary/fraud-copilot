"""Fraud scoring endpoint with real-time drift tracking, shadow scoring, and WebSocket broadcast."""
from __future__ import annotations

import asyncio
import time
import uuid
from datetime import datetime, timezone

import structlog
from fastapi import APIRouter, Depends, Request

from app.db.repository import repository
from app.metrics import metrics
from app.models.schemas import (
    BatchScoreRequest,
    BatchScoreResponse,
    PaymentBatchScoreRequest,
    PaymentBatchScoreResponse,
    PaymentScoreRequest,
    PaymentScoreResponse,
    ScoreRequest,
    ScoreResponse,
)
from app.routers.stream import stream_manager
from app.scoring.drift import drift_monitor, payment_drift_monitor
from app.scoring.payment_predict import score_payment_batch, score_payment_transaction
from app.scoring.predict import score_batch, score_transaction
from app.scoring.shadow import shadow_engine
from app.security.rbac import UserRole, require_role, resolve_tenant_id

logger = structlog.get_logger(__name__)
_background_tasks: set[asyncio.Task] = set()


def _schedule_broadcast(payload: dict) -> None:
    """Schedule a tracked WebSocket broadcast task and log unexpected failures."""
    task = asyncio.create_task(stream_manager.broadcast(payload))
    _background_tasks.add(task)

    def _on_done(t: asyncio.Task) -> None:
        _background_tasks.discard(t)
        if not t.cancelled():
            exc = t.exception()
            if exc is not None:
                logger.warning("ws_broadcast_task_failed", error=str(exc))

    task.add_done_callback(_on_done)


router = APIRouter(
    tags=["scoring"],
    dependencies=[
        Depends(
            require_role(
                UserRole.ANALYST_L1,
                UserRole.INVESTIGATOR_L2,
                UserRole.COMPLIANCE_OFFICER,
                UserRole.ADMIN,
            )
        )
    ],
)


def _extract_feature_dict(req: ScoreRequest) -> dict[str, float]:
    """Extract numeric features from ScoreRequest for MLOps drift monitoring."""
    d = {"amount": float(req.amount), "time": float(req.time)}
    for i in range(1, 29):
        val = getattr(req, f"v{i}", None)
        if val is not None:
            d[f"v{i}"] = float(val)
    return d


@router.post("/score", response_model=ScoreResponse)
async def score(request: ScoreRequest) -> ScoreResponse:
    """Score a single transaction for fraud risk with MLOps drift and shadow scoring.

    Returns a risk score between 0.0 and 1.0, a boolean flag,
    model version, and Explainable AI risk factor attributions.
    """
    request_id = str(uuid.uuid4())
    start_time = time.perf_counter()
    logger.info("score_request", request_id=request_id, transaction_id=request.transaction_id)

    response = await asyncio.to_thread(score_transaction, request)
    latency_seconds = time.perf_counter() - start_time
    metrics.inc_scored(flagged=response.flagged, latency_seconds=latency_seconds)

    # 1. Record features for MLOps Concept Drift
    features = _extract_feature_dict(request)
    drift_monitor.record_inference(features)

    # 2. Asynchronous Champion / Challenger Shadow Scoring
    shadow_engine.score_challenger_async(request, response)

    # 3. Real-time WebSocket Broadcast
    if stream_manager.active_connections:
        _schedule_broadcast({
            "event": "TRANSACTION_SCORED",
            "tenant_id": "default",
            "transaction_id": response.transaction_id,
            "amount": request.amount,
            "risk_score": response.risk_score,
            "flagged": response.flagged,
            "alert_level": "CRITICAL" if response.risk_score >= 0.8 else ("WARNING" if response.flagged else "NORMAL"),
            "model_version": response.model_version,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        })

    logger.info(
        "score_response",
        request_id=request_id,
        transaction_id=response.transaction_id,
        risk_score=response.risk_score,
        flagged=response.flagged,
    )
    return response


@router.post("/score/batch", response_model=BatchScoreResponse)
async def score_transactions_batch(request: BatchScoreRequest) -> BatchScoreResponse:
    """Score a batch of transactions using vectorized inference.

    Accepts up to 100 transactions per request, scores them simultaneously,
    and returns individual risk assessments alongside aggregate batch metrics.
    """
    request_id = str(uuid.uuid4())
    logger.info("score_batch_request", request_id=request_id, batch_size=len(request.transactions))

    response = await asyncio.to_thread(score_batch, request.transactions)
    for res in response.results:
        metrics.inc_scored(flagged=res.flagged, latency_seconds=response.total_latency_ms / (1000.0 * max(1, len(response.results))))

    # Record every transaction in batch for drift monitoring; shadow-score lead item
    if request.transactions:
        for txn in request.transactions:
            drift_monitor.record_inference(_extract_feature_dict(txn))
        if response.results:
            shadow_engine.score_challenger_async(request.transactions[0], response.results[0])

    logger.info(
        "score_batch_response",
        request_id=request_id,
        total_processed=response.total_processed,
        total_flagged=response.total_flagged,
        latency_ms=response.total_latency_ms,
    )
    return response


@router.get(
    "/scoring/drift",
    dependencies=[Depends(require_role(UserRole.INVESTIGATOR_L2, UserRole.COMPLIANCE_OFFICER, UserRole.ADMIN))],
)
def get_scoring_drift_report(model: str = "payment"):
    """Retrieve real-time Population Stability Index (PSI) drift monitoring metrics."""
    if model == "v1":
        return drift_monitor.evaluate_drift()
    if payment_drift_monitor.baseline_source == "trained_model_artifact":
        return payment_drift_monitor.evaluate_drift()
    return drift_monitor.evaluate_drift()


@router.get(
    "/scoring/shadow-metrics",
    dependencies=[Depends(require_role(UserRole.INVESTIGATOR_L2, UserRole.COMPLIANCE_OFFICER, UserRole.ADMIN))],
)
def get_shadow_scoring_metrics():
    """Retrieve Champion vs Challenger model divergence and agreement telemetry."""
    return shadow_engine.get_metrics()


@router.post("/score/payment", response_model=PaymentScoreResponse)
async def score_payment(payload: PaymentScoreRequest, request: Request) -> PaymentScoreResponse:
    """Real-world payment fraud scoring using stateful Redis/memory velocity, XGBoost, policy rules, and auto-case creation."""
    effective_tenant = resolve_tenant_id(request, payload.tenant_id)
    if effective_tenant != payload.tenant_id:
        payload = payload.model_copy(update={"tenant_id": effective_tenant})

    start_time = time.perf_counter()
    response = await asyncio.to_thread(score_payment_transaction, payload)
    latency_seconds = time.perf_counter() - start_time
    metrics.inc_scored(flagged=response.flagged, latency_seconds=latency_seconds)

    if stream_manager.active_connections:
        _schedule_broadcast({
            "event": "TRANSACTION_SCORED",
            "tenant_id": payload.tenant_id,
            "transaction_id": response.transaction_id,
            "account_number": payload.account_number,
            "upi_id": payload.counterparty_id,
            "amount": payload.amount,
            "risk_score": response.risk_score,
            "decision": response.decision,
            "flagged": response.flagged,
            "created_case_id": response.created_case_id,
            "alert_level": "CRITICAL" if response.decision == "BLOCK_AND_CASE" else ("WARNING" if response.decision == "CHALLENGE_STEP_UP" else "NORMAL"),
            "model_version": response.model_version,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        })
    return response


@router.post("/score/payment/batch", response_model=PaymentBatchScoreResponse)
async def score_payment_batch_endpoint(payload: PaymentBatchScoreRequest, request: Request) -> PaymentBatchScoreResponse:
    """Score up to 100 real-world payment telemetry transactions with stateful velocity & auto-case generation."""
    items = []
    for item in payload.transactions:
        effective_tenant = resolve_tenant_id(request, item.tenant_id)
        items.append(item.model_copy(update={"tenant_id": effective_tenant}) if effective_tenant != item.tenant_id else item)
    response = await asyncio.to_thread(score_payment_batch, items)
    per_item_latency = response.total_latency_ms / (1000.0 * max(1, len(response.results)))
    for res in response.results:
        metrics.inc_scored(flagged=res.flagged, latency_seconds=per_item_latency)
    return response


@router.get(
    "/scoring/feedback",
    dependencies=[Depends(require_role(UserRole.INVESTIGATOR_L2, UserRole.COMPLIANCE_OFFICER, UserRole.ADMIN))],
)
def get_analyst_feedback(request: Request, tenant_id: str = "default"):
    """Return active-learning analyst fraud/false-positive disposition records."""
    effective_tenant = resolve_tenant_id(request, tenant_id)
    records = repository.get_feedback_records(tenant_id=effective_tenant)
    return {"count": len(records), "records": records}
