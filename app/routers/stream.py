"""WebSocket real-time event streaming and live transaction simulation router."""
from __future__ import annotations

import asyncio
import json
import random
import secrets
import uuid
from datetime import datetime, timezone
from typing import Any

import structlog
from fastapi import APIRouter, Depends, Request, WebSocket, WebSocketDisconnect, status
from pydantic import BaseModel, Field

from app.config import get_settings
from app.models.schemas import PaymentScoreRequest
from app.security.auth import decode_access_token, verify_api_key
from app.security.pii_masker import mask_account_number, mask_pii
from app.security.rbac import UserRole, require_role, resolve_tenant_id

logger = structlog.get_logger(__name__)

router = APIRouter(tags=["streaming"])

# Loop-bound async ingestion queue for non-blocking background payment stream scoring
_ingestion_queue: asyncio.Queue[PaymentScoreRequest] | None = None
_ingestion_queue_loop: asyncio.AbstractEventLoop | None = None


def get_ingestion_queue() -> asyncio.Queue[PaymentScoreRequest]:
    """Return an asyncio.Queue bound to the currently running event loop."""
    global _ingestion_queue, _ingestion_queue_loop
    loop = asyncio.get_running_loop()
    if _ingestion_queue is None or _ingestion_queue_loop is not loop:
        _ingestion_queue = asyncio.Queue(maxsize=1000)
        _ingestion_queue_loop = loop
    return _ingestion_queue


async def payment_ingestion_worker() -> None:
    """Background async consumer scoring queued payment events and broadcasting live alerts."""
    from app.metrics import metrics
    from app.scoring.payment_predict import score_payment_transaction

    queue = get_ingestion_queue()
    logger.info("payment_ingestion_worker_started")
    try:
        while True:
            req = await queue.get()
            try:
                res = await asyncio.to_thread(score_payment_transaction, req)
                metrics.inc_scored(flagged=res.flagged)
                if stream_manager.active_connections:
                    await stream_manager.broadcast({
                        "event": "TRANSACTION_SCORED",
                        "tenant_id": req.tenant_id,
                        "transaction_id": res.transaction_id,
                        "account_number": req.account_number,
                        "upi_id": req.counterparty_id,
                        "amount": req.amount,
                        "risk_score": res.risk_score,
                        "decision": res.decision,
                        "flagged": res.flagged,
                        "created_case_id": res.created_case_id,
                        "alert_level": "CRITICAL" if res.decision == "BLOCK_AND_CASE" else ("WARNING" if res.decision == "CHALLENGE_STEP_UP" else "NORMAL"),
                        "model_version": res.model_version,
                        "timestamp": datetime.now(timezone.utc).isoformat(),
                    })
            except Exception as e:
                logger.error("ingestion_worker_scoring_failed", error=str(e), transaction_id=req.transaction_id)
            finally:
                queue.task_done()
    except asyncio.CancelledError:
        logger.info("payment_ingestion_worker_stopped")


class StreamManager:
    """Thread-safe WebSocket client connection hub with tenant isolation and role-based PII masking."""

    def __init__(self):
        self.active_connections: list[WebSocket] = []
        self._client_meta: dict[WebSocket, dict[str, str]] = {}
        self._lock = asyncio.Lock()

    async def connect(
        self,
        websocket: WebSocket,
        tenant_id: str = "default",
        role: str = UserRole.ADMIN.value,
    ) -> None:
        await websocket.accept()
        async with self._lock:
            self.active_connections.append(websocket)
            self._client_meta[websocket] = {"tenant_id": tenant_id, "role": role}
        logger.info("websocket_client_connected", total_clients=len(self.active_connections), tenant_id=tenant_id)

    async def disconnect(self, websocket: WebSocket) -> None:
        async with self._lock:
            if websocket in self.active_connections:
                self.active_connections.remove(websocket)
            self._client_meta.pop(websocket, None)
        logger.info("websocket_client_disconnected", total_clients=len(self.active_connections))

    async def broadcast(self, message: dict[str, Any]) -> None:
        """Broadcast payload strictly to same-tenant WebSocket subscribers, masking PII for L1 analysts."""
        msg_tenant = str(message.get("tenant_id", "default"))
        dead_connections = []

        async with self._lock:
            clients = [(ws, dict(self._client_meta.get(ws, {"tenant_id": "default", "role": UserRole.ADMIN.value}))) for ws in self.active_connections]

        for ws, meta in clients:
            if meta.get("tenant_id", "default") != msg_tenant:
                continue
            out_msg = message
            if meta.get("role") == UserRole.ANALYST_L1.value:
                out_msg = dict(message)
                if out_msg.get("account_number"):
                    out_msg["account_number"] = mask_account_number(str(out_msg["account_number"]))
                if out_msg.get("upi_id"):
                    out_msg["upi_id"] = mask_pii(str(out_msg["upi_id"]))
            try:
                await ws.send_text(json.dumps(out_msg))
            except Exception:
                dead_connections.append(ws)

        if dead_connections:
            async with self._lock:
                for dead in dead_connections:
                    if dead in self.active_connections:
                        self.active_connections.remove(dead)
                    self._client_meta.pop(dead, None)


# Global singleton stream manager
stream_manager = StreamManager()


@router.websocket("/ws/live-transactions")
async def websocket_live_transactions(websocket: WebSocket):
    """Real-time WebSocket endpoint streaming scored transactions and fraud alerts."""
    settings = get_settings()
    token = (
        websocket.cookies.get("fraud_copilot_jwt", "").strip()
        or websocket.query_params.get("token", "").strip()
    )
    api_key_hdr = websocket.headers.get("x-api-key", "").strip()
    is_dev = settings.environment.strip().lower() == "development"

    ws_tenant = "default"
    ws_role = UserRole.ADMIN.value

    if token:
        try:
            claims = decode_access_token(token)
            sub = str(claims.get("sub", ""))
            ws_role = str(claims.get("role", "")).upper()
            ws_tenant = str(claims.get("tenant_id", "default"))
            if claims.get("sub_type") == "user" or sub.startswith("user-"):
                from app.db.repository import repository
                db_user = repository.get_user_by_id(sub)
                if not db_user or not db_user.is_active:
                    await websocket.close(code=1008)
                    return
                ws_role = str(db_user.role).upper()
                ws_tenant = str(db_user.tenant_id)
            if ws_role == UserRole.USER.value:
                await websocket.close(code=1008)
                return
        except Exception:
            await websocket.close(code=1008)
            return
    elif settings.api_key.strip():
        if not api_key_hdr or not secrets.compare_digest(api_key_hdr, settings.api_key.strip()):
            await websocket.close(code=1008)
            return
        ws_role = UserRole.ANALYST_L1.value
    elif not is_dev:
        await websocket.close(code=1008)
        return

    await stream_manager.connect(websocket, tenant_id=ws_tenant, role=ws_role)
    # Send initial welcome / handshake event
    try:
        await websocket.send_text(json.dumps({
            "event": "CONNECTED",
            "message": "Connected to Tier-1 Live Fraud Copilot Transaction Stream",
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }))
        while True:
            # Keep socket alive and respond to client pings
            data = await websocket.receive_text()
            if data.strip().lower() == "ping":
                await websocket.send_text(json.dumps({"event": "PONG", "timestamp": datetime.now(timezone.utc).isoformat()}))
    except WebSocketDisconnect:
        await stream_manager.disconnect(websocket)
    except Exception as e:
        logger.warning("websocket_session_error", error=str(e))
        await stream_manager.disconnect(websocket)


class SimulateStreamRequest(BaseModel):
    count: int = Field(default=5, ge=1, le=50, description="Number of transactions to generate")
    delay_ms: int = Field(default=100, ge=0, le=2000, description="Delay between events in milliseconds")
    high_risk_ratio: float = Field(default=0.4, ge=0.0, le=1.0, description="Target probability of high-risk transactions")


@router.post(
    "/ingest/transaction",
    status_code=status.HTTP_202_ACCEPTED,
    dependencies=[Depends(verify_api_key), Depends(require_role(UserRole.INVESTIGATOR_L2, UserRole.ADMIN))],
)
async def ingest_payment_transaction(payload: PaymentScoreRequest, request: Request):
    """Enqueue a real-world payment transaction for asynchronous background scoring & WebSocket broadcast."""
    effective_tenant = resolve_tenant_id(request, payload.tenant_id)
    if effective_tenant != payload.tenant_id:
        payload = payload.model_copy(update={"tenant_id": effective_tenant})
    queue = get_ingestion_queue()
    if queue.full():
        return {"status": "queue_full", "accepted": False, "queue_depth": queue.qsize()}
    await queue.put(payload)
    return {
        "status": "queued",
        "accepted": True,
        "transaction_id": payload.transaction_id,
        "queue_depth": queue.qsize(),
    }


@router.post(
    "/scoring/simulate-stream",
    dependencies=[Depends(verify_api_key), Depends(require_role(UserRole.INVESTIGATOR_L2, UserRole.ADMIN))],
)
async def simulate_transaction_stream(body: SimulateStreamRequest = SimulateStreamRequest()):
    """Development utility to emit simulated transactions and high-risk alerts over WebSockets."""
    accounts = ["051204618723", "382675869261", "991204128491", "441092837192", "882104928172"]
    upis = ["sudiksha01@ibl", "narayangirin@ibl", "paytm-user@ybl", "merchant@okaxis", "alex99@oksbi"]
    merchants = ["Jacobson Ltd", "Alvarado, Rangel and Collins", "Amazon Web Services", "Apple Store NYC", "Crypto OTC Exchange"]

    generated = []

    for i in range(body.count):
        is_high_risk = random.random() < body.high_risk_ratio
        risk_score = round(random.uniform(0.78, 0.99) if is_high_risk else random.uniform(0.01, 0.35), 4)
        amount = round(random.uniform(5000.0, 150000.0) if is_high_risk else random.uniform(10.0, 1200.0), 2)
        txn_id = f"TXN-SIM-{uuid.uuid4().hex[:8].upper()}"

        event_payload = {
            "event": "TRANSACTION_SCORED",
            "transaction_id": txn_id,
            "account_number": random.choice(accounts),
            "upi_id": random.choice(upis),
            "merchant": random.choice(merchants),
            "amount": amount,
            "risk_score": risk_score,
            "flagged": risk_score >= 0.5,
            "alert_level": "CRITICAL" if risk_score >= 0.85 else ("WARNING" if risk_score >= 0.5 else "LOW"),
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }

        generated.append(event_payload)
        await stream_manager.broadcast(event_payload)

        if body.delay_ms > 0 and i < body.count - 1:
            await asyncio.sleep(body.delay_ms / 1000.0)

    return {
        "status": "stream_simulated",
        "events_emitted": len(generated),
        "active_subscribers": len(stream_manager.active_connections),
        "events": generated,
    }
