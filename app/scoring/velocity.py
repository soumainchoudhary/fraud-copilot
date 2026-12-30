"""Stateful real-time velocity, device novelty, and geo-travel feature engine.

Uses Redis when REDIS_URL is configured, with a thread-safe in-memory sliding-window fallback.
"""
from __future__ import annotations

import json
import math
import os
import threading
import time
from collections import OrderedDict, defaultdict, deque
from datetime import datetime, timezone
from typing import Any, Optional

import structlog

from app.config import get_settings
from app.models.schemas import PaymentScoreRequest

logger = structlog.get_logger(__name__)

MCC_RISK_WEIGHTS: dict[str, float] = {
    "crypto_exchange": 0.92,
    "wire_transfer": 0.85,
    "gaming": 0.78,
    "gambling": 0.88,
    "electronics": 0.65,
    "luxury_goods": 0.70,
    "travel": 0.45,
    "shopping_net": 0.50,
    "misc_net": 0.55,
    "retail": 0.25,
    "grocery": 0.12,
    "grocery_pos": 0.12,
    "utilities": 0.08,
}

RAIL_RISK_WEIGHTS: dict[str, float] = {
    "WIRE": 0.80,
    "UPI": 0.55,
    "IMPS": 0.60,
    "CARD": 0.45,
}

PAYMENT_FEATURE_NAMES: list[str] = [
    "amount",
    "log_amount",
    "hour_sin",
    "hour_cos",
    "is_night_txn",
    "txns_1h",
    "txns_24h",
    "amount_sum_1h",
    "amount_sum_24h",
    "amount_ratio_vs_avg",
    "unique_devices_7d",
    "unique_ips_7d",
    "unique_recipients_24h",
    "is_new_device",
    "is_new_ip",
    "is_new_recipient",
    "time_since_last_txn_sec",
    "geo_velocity_kmh",
    "mcc_risk_weight",
    "rail_risk_weight",
]


def haversine_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    """Calculate great-circle distance in kilometers between two coordinates."""
    r = 6371.0
    phi1 = math.radians(lat1)
    phi2 = math.radians(lat2)
    d_phi = math.radians(lat2 - lat1)
    d_lambda = math.radians(lon2 - lon1)
    a = (
        math.sin(d_phi / 2.0) ** 2
        + math.cos(phi1) * math.cos(phi2) * math.sin(d_lambda / 2.0) ** 2
    )
    return 2.0 * r * math.atan2(math.sqrt(a), math.sqrt(max(0.0, 1.0 - a)))


def _parse_epoch(ts_str: Optional[str]) -> float:
    now = time.time()
    if not ts_str:
        return now
    try:
        dt = datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        parsed = dt.timestamp()
        # Prevent spoofed future timestamps from skewing sliding velocity windows
        return min(parsed, now + 300.0)
    except Exception:
        return now


_MAX_TRACKED_ACCOUNTS = 50_000


class VelocityEngine:
    """Computes stateful velocity, entity novelty, and geo-travel features per account."""

    def __init__(self, redis_url: Optional[str] = None, max_accounts: int = _MAX_TRACKED_ACCOUNTS):
        self._lock = threading.Lock()
        self._max_accounts = max(1, max_accounts)
        self._events: OrderedDict[str, deque[dict[str, Any]]] = OrderedDict()
        self._known_devices: dict[str, set[str]] = defaultdict(set)
        self._known_ips: dict[str, set[str]] = defaultdict(set)
        self._known_recipients: dict[str, set[str]] = defaultdict(set)
        self._redis_client = None

        target_url = redis_url or os.getenv("REDIS_URL") or get_settings().redis_url
        if target_url:
            try:
                import importlib
                redis_mod = importlib.import_module("redis")
                self._redis_client = redis_mod.Redis.from_url(target_url, decode_responses=True)
                self._redis_client.ping()
                logger.info("velocity_engine_redis_connected")
            except Exception as e:
                logger.warning("velocity_engine_redis_unavailable_using_memory", error=str(e))
                self._redis_client = None

    def reset(self) -> None:
        """Clear in-memory velocity history (useful for tests)."""
        with self._lock:
            self._events.clear()
            self._known_devices.clear()
            self._known_ips.clear()
            self._known_recipients.clear()

    def _load_recent_redis(self, account_key: str, cutoff_7d: float) -> list[dict[str, Any]]:
        if self._redis_client is None:
            return []
        try:
            rk = f"vel:events:{account_key}"
            self._redis_client.zremrangebyscore(rk, 0, cutoff_7d)
            raw_items = self._redis_client.zrangebyscore(rk, cutoff_7d, "+inf")
            return [json.loads(item) for item in raw_items]
        except Exception:
            return []

    def _load_known_entities_redis(self, account_key: str) -> tuple[set[str], set[str], set[str]]:
        if self._redis_client is None:
            return set(), set(), set()
        try:
            devs = set(self._redis_client.smembers(f"vel:devices:{account_key}") or ())
            ips = set(self._redis_client.smembers(f"vel:ips:{account_key}") or ())
            recs = set(self._redis_client.smembers(f"vel:recipients:{account_key}") or ())
            return devs, ips, recs
        except Exception:
            return set(), set(), set()

    def _store_redis(self, account_key: str, event: dict[str, Any], trust_entities: bool = True) -> None:
        if self._redis_client is None:
            return
        try:
            rk = f"vel:events:{account_key}"
            payload = json.dumps(event)
            pipe = self._redis_client.pipeline()
            pipe.zadd(rk, {payload: event["ts"]})
            pipe.expire(rk, 7 * 86400 + 60)
            if trust_entities:
                pipe.sadd(f"vel:devices:{account_key}", event["device_id"])
                pipe.sadd(f"vel:ips:{account_key}", event["ip_address"])
                pipe.sadd(f"vel:recipients:{account_key}", event["counterparty_id"])
            pipe.execute()
        except Exception:
            pass

    def _get_or_create_deque(self, account_key: str) -> deque[dict[str, Any]]:
        """Return per-account deque with bounded LRU eviction to prevent OOM under account spraying."""
        dq = self._events.get(account_key)
        if dq is not None:
            self._events.move_to_end(account_key)
            return dq
        if len(self._events) >= self._max_accounts:
            evicted_key, _ = self._events.popitem(last=False)
            self._known_devices.pop(evicted_key, None)
            self._known_ips.pop(evicted_key, None)
            self._known_recipients.pop(evicted_key, None)
        dq = deque(maxlen=500)
        self._events[account_key] = dq
        return dq

    def record_transaction(
        self,
        req: PaymentScoreRequest,
        trust_entities: bool = True,
    ) -> None:
        """Persist transaction into velocity timeline, promoting entity sets only for trusted approvals."""
        ts = _parse_epoch(req.timestamp)
        account_key = f"{req.tenant_id}:{req.account_number}"
        event_rec = {
            "ts": ts,
            "amount": float(req.amount),
            "counterparty_id": req.counterparty_id,
            "device_id": req.device_id,
            "ip_address": req.ip_address,
            "geo_lat": float(req.geo_lat),
            "geo_lon": float(req.geo_lon),
            "trusted": bool(trust_entities),
        }
        with self._lock:
            self._get_or_create_deque(account_key).append(event_rec)
            if trust_entities:
                self._known_devices[account_key].add(req.device_id)
                self._known_ips[account_key].add(req.ip_address)
                self._known_recipients[account_key].add(req.counterparty_id)
        # Perform network I/O outside in-memory lock to avoid thread contention
        self._store_redis(account_key, event_rec, trust_entities=trust_entities)

    def compute_and_record(
        self,
        req: PaymentScoreRequest,
        record: bool = True,
        trust_entities: bool = True,
    ) -> dict[str, float]:
        """Compute stateful behavioral features for a payment request and optionally append to state."""
        ts = _parse_epoch(req.timestamp)
        dt = datetime.fromtimestamp(ts, tz=timezone.utc)
        hour_float = dt.hour + dt.minute / 60.0 + dt.second / 3600.0
        hour_sin = math.sin(2.0 * math.pi * hour_float / 24.0)
        hour_cos = math.cos(2.0 * math.pi * hour_float / 24.0)
        is_night = 1.0 if (dt.hour < 5 or dt.hour >= 23) else 0.0

        cutoff_1h = ts - 3600.0
        cutoff_24h = ts - 86400.0
        cutoff_7d = ts - 7.0 * 86400.0
        account_key = f"{req.tenant_id}:{req.account_number}"

        with self._lock:
            if self._redis_client is not None:
                history = self._load_recent_redis(account_key, cutoff_7d)
            else:
                # Prune events older than 7 days
                dq = self._get_or_create_deque(account_key)
                while dq and dq[0]["ts"] < cutoff_7d:
                    dq.popleft()
                history = list(dq)

            events_1h = [e for e in history if e["ts"] >= cutoff_1h and e["ts"] <= ts]
            events_24h = [e for e in history if e["ts"] >= cutoff_24h and e["ts"] <= ts]
            events_7d = [e for e in history if e["ts"] <= ts]

            txns_1h = float(len(events_1h) + 1)
            txns_24h = float(len(events_24h) + 1)
            amount_sum_1h = float(sum(e["amount"] for e in events_1h) + req.amount)
            amount_sum_24h = float(sum(e["amount"] for e in events_24h) + req.amount)

            if history:
                avg_amt = sum(e["amount"] for e in history) / len(history)
                amount_ratio_vs_avg = req.amount / max(avg_amt, 10.0)
            else:
                amount_ratio_vs_avg = 1.0

            devices_7d = {e["device_id"] for e in events_7d}
            ips_7d = {e["ip_address"] for e in events_7d}
            recipients_24h = {e["counterparty_id"] for e in events_24h}

            # Novelty flags (true only if user has prior history and hasn't used this entity)
            r_devs, r_ips, r_recs = self._load_known_entities_redis(account_key)
            known_devs = self._known_devices[account_key] | r_devs
            known_ips = self._known_ips[account_key] | r_ips
            known_recs = self._known_recipients[account_key] | r_recs

            trusted_events_7d = [e for e in events_7d if e.get("trusted", True)]
            trusted_devs_7d = {e["device_id"] for e in trusted_events_7d}
            trusted_ips_7d = {e["ip_address"] for e in trusted_events_7d}
            trusted_recs_24h = {e["counterparty_id"] for e in events_24h if e.get("trusted", True)}

            has_history = len(history) > 0
            is_new_device = 1.0 if (has_history and req.device_id not in known_devs and req.device_id not in trusted_devs_7d) else 0.0
            is_new_ip = 1.0 if (has_history and req.ip_address not in known_ips and req.ip_address not in trusted_ips_7d) else 0.0
            is_new_recipient = 1.0 if (has_history and req.counterparty_id not in known_recs and req.counterparty_id not in trusted_recs_24h) else 0.0

            devices_7d.add(req.device_id)
            ips_7d.add(req.ip_address)
            recipients_24h.add(req.counterparty_id)

            # Time delta & impossible-travel geo velocity relative to most recent prior event
            prior_events = [e for e in history if e["ts"] <= ts]
            if prior_events:
                prev = max(prior_events, key=lambda e: e["ts"])
                dt_sec = max(1.0, ts - prev["ts"])
                dist_km = haversine_km(prev["geo_lat"], prev["geo_lon"], req.geo_lat, req.geo_lon)
                geo_velocity_kmh = min(20000.0, dist_km / (dt_sec / 3600.0))
            else:
                dt_sec = 86400.0
                geo_velocity_kmh = 0.0

            if record:
                event_rec = {
                    "ts": ts,
                    "amount": float(req.amount),
                    "counterparty_id": req.counterparty_id,
                    "device_id": req.device_id,
                    "ip_address": req.ip_address,
                    "geo_lat": float(req.geo_lat),
                    "geo_lon": float(req.geo_lon),
                    "trusted": bool(trust_entities),
                }
                self._get_or_create_deque(account_key).append(event_rec)
                if trust_entities:
                    self._known_devices[account_key].add(req.device_id)
                    self._known_ips[account_key].add(req.ip_address)
                    self._known_recipients[account_key].add(req.counterparty_id)
                self._store_redis(account_key, event_rec, trust_entities=trust_entities)

        mcc_key = req.merchant_category.strip().lower()
        mcc_risk = MCC_RISK_WEIGHTS.get(mcc_key, 0.35)
        rail_risk = RAIL_RISK_WEIGHTS.get(req.payment_rail.upper(), 0.50)

        return {
            "amount": round(float(req.amount), 4),
            "log_amount": round(math.log1p(float(req.amount)), 6),
            "hour_sin": round(hour_sin, 6),
            "hour_cos": round(hour_cos, 6),
            "is_night_txn": is_night,
            "txns_1h": txns_1h,
            "txns_24h": txns_24h,
            "amount_sum_1h": round(amount_sum_1h, 2),
            "amount_sum_24h": round(amount_sum_24h, 2),
            "amount_ratio_vs_avg": round(min(amount_ratio_vs_avg, 100.0), 4),
            "unique_devices_7d": float(len(devices_7d)),
            "unique_ips_7d": float(len(ips_7d)),
            "unique_recipients_24h": float(len(recipients_24h)),
            "is_new_device": is_new_device,
            "is_new_ip": is_new_ip,
            "is_new_recipient": is_new_recipient,
            "time_since_last_txn_sec": round(dt_sec, 2),
            "geo_velocity_kmh": round(geo_velocity_kmh, 2),
            "mcc_risk_weight": mcc_risk,
            "rail_risk_weight": rail_risk,
        }


# Global singleton velocity engine
velocity_engine = VelocityEngine()
