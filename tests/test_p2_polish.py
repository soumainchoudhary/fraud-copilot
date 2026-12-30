"""P2 polish tests: production fail-fast startup, LLM circuit breaker, chunked size limit, and metrics."""
from __future__ import annotations

import asyncio
from unittest.mock import patch

import pytest
from starlette.requests import Request
from starlette.responses import PlainTextResponse

from app.config import Settings
from app.main import app, lifespan
from app.metrics import MetricsRegistry
from app.rag import generate
from app.security.headers import MAX_BODY_BYTES, RequestSizeLimitMiddleware


def test_production_lifespan_fails_fast_on_weak_secret():
    """Production startup aborts if AUTH_SECRET_KEY is placeholder or shorter than 32 chars."""
    bad_settings = Settings(
        environment="production",
        api_key="valid-prod-key",
        auth_secret_key="short-secret",
    )

    async def _run():
        async with lifespan(app):
            pass

    with patch("app.main.get_settings", return_value=bad_settings):
        with pytest.raises(RuntimeError, match="AUTH_SECRET_KEY"):
            asyncio.run(_run())


def test_production_lifespan_fails_fast_on_missing_api_key():
    """Production startup aborts if API_KEY is empty."""
    bad_settings = Settings(
        environment="production",
        api_key="",
        auth_secret_key="x" * 40,
    )

    async def _run():
        async with lifespan(app):
            pass

    with patch("app.main.get_settings", return_value=bad_settings):
        with pytest.raises(RuntimeError, match="API_KEY"):
            asyncio.run(_run())


def test_gemini_circuit_breaker_opens_and_resets():
    """Circuit breaker opens after 3 consecutive failures and closes on success."""
    generate._cb_record_success()
    assert not generate._cb_is_open()
    generate._cb_record_failure()
    generate._cb_record_failure()
    assert not generate._cb_is_open()
    generate._cb_record_failure()
    assert generate._cb_is_open()
    generate._cb_record_success()
    assert not generate._cb_is_open()


def test_chunked_body_limit_rejects_oversized_request():
    """RequestSizeLimitMiddleware returns 413 for chunked POST bodies exceeding MAX_BODY_BYTES."""
    middleware = RequestSizeLimitMiddleware(app=None)
    oversized = b"a" * (MAX_BODY_BYTES + 10)
    sent = False

    async def receive():
        nonlocal sent
        if not sent:
            sent = True
            return {"type": "http.request", "body": oversized, "more_body": False}
        return {"type": "http.request", "body": b"", "more_body": False}

    scope = {
        "type": "http",
        "method": "POST",
        "path": "/score",
        "headers": [],  # No Content-Length (simulates chunked transfer encoding)
    }
    req = Request(scope, receive)

    async def call_next(_req):
        return PlainTextResponse("ok")

    resp = asyncio.run(middleware.dispatch(req, call_next))
    assert resp.status_code == 413


def test_metrics_registry_exports_histogram_and_http_counters():
    """MetricsRegistry emits Prometheus histogram buckets and HTTP status counters."""
    reg = MetricsRegistry()
    reg.inc_scored(flagged=True, latency_seconds=0.04)
    reg.inc_http_request("GET", 200)
    reg.inc_http_request("POST", 403)
    text = reg.export_text()
    assert 'fraud_scoring_latency_seconds_bucket{le="0.05"} 1' in text
    assert 'fraud_http_requests_total{method="GET",status_class="2xx"} 1' in text
    assert 'fraud_http_requests_total{method="POST",status_class="4xx"} 1' in text
