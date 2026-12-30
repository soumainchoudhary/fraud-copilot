"""Fraud Investigation Copilot — FastAPI Application.

Tier-1 Enterprise platform:
1. /score — ML-based fraud risk scoring (XGBoost) + Champion/Challenger shadow + MLOps drift
2. /ask   — RAG-powered investigation assistant (ChromaDB + BM25 + Gemini)
3. /cases — Multi-tenant case repository, mule network graph, FinCEN SAR compliance
4. /ws    — Real-time live transaction event streaming
"""
import asyncio
import logging
import uuid
from contextlib import asynccontextmanager
from pathlib import Path

import structlog
from fastapi import Depends, FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.config import get_settings
from app.db.database import init_db
from app.db.repository import repository
from app.graph.graph_service import get_graph_service
from app.rag.hybrid_retriever import get_bm25_index
from app.routers.admin import router as admin_router
from app.routers.ask import router as ask_router
from app.routers.auth import router as auth_router
from app.routers.cases import _load_cases
from app.routers.cases import router as cases_router
from app.routers.customer import router as customer_router
from app.routers.health import router as health_router
from app.routers.legal import router as legal_router
from app.routers.metrics import router as metrics_router
from app.routers.score import router as score_router
from app.routers.stream import payment_ingestion_worker
from app.routers.stream import router as stream_router
from app.security.auth import verify_api_key
from app.security.headers import RequestSizeLimitMiddleware, SecurityHeadersMiddleware
from app.security.rate_limiter import RateLimitMiddleware

# Configure structured logging
structlog.configure(
    processors=[
        structlog.contextvars.merge_contextvars,
        structlog.processors.add_log_level,
        structlog.processors.TimeStamper(fmt="iso"),
        structlog.dev.ConsoleRenderer()
        if get_settings().log_level == "DEBUG"
        else structlog.processors.JSONRenderer(),
    ],
    wrapper_class=structlog.make_filtering_bound_logger(
        getattr(logging, get_settings().log_level.upper(), logging.INFO)
    ),
)

logger = structlog.get_logger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Application lifespan — initialize database, load model, warm up graph, BM25, and ChromaDB."""
    settings = get_settings()
    if settings.sentry_dsn.strip():
        try:
            import importlib
            sentry_sdk = importlib.import_module("sentry_sdk")
            sentry_sdk.init(
                dsn=settings.sentry_dsn.strip(),
                environment=settings.environment,
                send_default_pii=False,
                traces_sample_rate=0.1,
            )
            logger.info("sentry_initialized", environment=settings.environment)
        except Exception as e:
            logger.warning("sentry_init_skipped", error=str(e))
    logger.info("startup", model_path=settings.model_path, gemini_model=settings.gemini_model, environment=settings.environment)

    # Fail fast on insecure configuration in production
    if settings.environment.strip().lower() == "production":
        from app.security.auth import _DEV_PLACEHOLDER_SECRET
        secret = settings.auth_secret_key.strip()
        if not secret or secret == _DEV_PLACEHOLDER_SECRET or len(secret) < 32:
            raise RuntimeError(
                "Production startup aborted: AUTH_SECRET_KEY must be set to a non-default secret (>= 32 chars)."
            )
        if not settings.api_key.strip():
            raise RuntimeError(
                "Production startup aborted: API_KEY must be configured."
            )
        if settings.enable_demo_login:
            logger.warning("production_demo_login_ignored", reason="ENVIRONMENT=production overrides ENABLE_DEMO_LOGIN")

    # Initialize relational database tables & seed synthetic cases + users if needed
    try:
        init_db()
        seeded_count = repository.seed_if_empty()
        user_count = repository.seed_users_if_empty()
        logger.info("relational_db_ready", seeded_cases=seeded_count, seeded_users=user_count)
    except Exception as e:
        logger.error("relational_db_init_failed", error=str(e))

    # Load ML models if artifacts exist
    model_path = Path(settings.model_path)
    if model_path.exists():
        from app.scoring.predict import load_model
        load_model()
        logger.info("model_ready", path=str(model_path))
    else:
        logger.warning("model_not_found", path=str(model_path),
                       hint="Run 'python -m app.scoring.train' to train the model")

    payment_model_path = Path(settings.payment_model_path)
    if payment_model_path.exists():
        from app.scoring.payment_predict import load_payment_model
        load_payment_model()
        logger.info("payment_model_ready", path=str(payment_model_path))
    else:
        logger.warning("payment_model_not_found", path=str(payment_model_path),
                       hint="Run 'python -m app.scoring.payment_train' to train the payment XGBoost model")

    # Warm up in-memory case database & entity graph
    cases = _load_cases()
    graph_svc = get_graph_service()
    if graph_svc.graph.number_of_nodes() == 0 and cases:
        graph_svc.build_graph(cases)
    logger.info("cases_and_graph_prewarmed", count=len(cases), graph_nodes=graph_svc.graph.number_of_nodes())

    # Prewarm BM25 sparse index
    bm25 = get_bm25_index()
    if bm25.doc_count == 0 and cases:
        bm25.fit(cases)

    # Auto-ingest ChromaDB vector store if empty and cases exist
    if settings.auto_ingest_on_startup and cases:
        try:
            from app.rag.ingest import ingest_cases
            from app.rag.retriever import get_collection
            coll = get_collection()
            if coll.count() == 0:
                ingested = ingest_cases(cases=cases)
                logger.info("chroma_auto_ingested", count=ingested)
            else:
                logger.info("chroma_ready", count=coll.count(), path=settings.chroma_persist_dir)
        except Exception as e:
            logger.warning("chroma_auto_ingest_skipped", error=str(e))

    # Start async background ingestion consumer
    worker_task = asyncio.create_task(payment_ingestion_worker())

    yield

    worker_task.cancel()
    try:
        await worker_task
    except asyncio.CancelledError:
        pass

    logger.info("shutdown")


# Create FastAPI app with native Pydantic v2 fast JSON serialization
app = FastAPI(
    title="Fraud Investigation Copilot",
    description=(
        "Tier-1 FinTech ML-based fraud scoring engine and RAG-powered investigation assistant. "
        "Score transactions for fraud risk, inspect mule network rings, generate FinCEN SARs, "
        "and track real-time WebSocket live transaction streams."
    ),
    version="2.0.0",
    lifespan=lifespan,
)


@app.exception_handler(StarletteHTTPException)
async def http_exception_handler(request: Request, exc: StarletteHTTPException):
    return JSONResponse(
        status_code=exc.status_code,
        content={"detail": exc.detail},
        headers=getattr(exc, "headers", None),
    )


@app.exception_handler(Exception)
async def unhandled_exception_handler(request: Request, exc: Exception):
    correlation_id = str(uuid.uuid4())
    logger.error(
        "unhandled_server_exception",
        correlation_id=correlation_id,
        path=request.url.path,
        error=str(exc),
        exc_info=True,
    )
    return JSONResponse(
        status_code=500,
        content={
            "detail": "Internal server error. Contact security team with correlation ID.",
            "correlation_id": correlation_id,
        },
    )


# Middlewares (Executed in reverse order: Headers -> RateLimiter -> CORS -> GZip -> Routers)
app.add_middleware(
    CORSMiddleware,
    allow_origins=get_settings().cors_origins,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["*"],
)
app.add_middleware(GZipMiddleware, minimum_size=1000)
app.add_middleware(RequestSizeLimitMiddleware)
app.add_middleware(RateLimitMiddleware)
app.add_middleware(SecurityHeadersMiddleware)


@app.middleware("http")
async def record_http_metrics(request: Request, call_next):
    from app.metrics import metrics
    response = await call_next(request)
    if request.url.path != "/metrics":
        metrics.inc_http_request(request.method, response.status_code)
    return response


# Health, legal, WebSocket stream, and Prometheus metrics endpoints
app.include_router(health_router)
app.include_router(legal_router)
app.include_router(metrics_router)
app.include_router(stream_router)
app.include_router(auth_router)

# Core business endpoints protected by API Key / JWT authentication
app.include_router(score_router, dependencies=[Depends(verify_api_key)])
app.include_router(ask_router, dependencies=[Depends(verify_api_key)])
app.include_router(cases_router, dependencies=[Depends(verify_api_key)])
app.include_router(customer_router, dependencies=[Depends(verify_api_key)])
app.include_router(admin_router, dependencies=[Depends(verify_api_key)])

# Mount static files and serve dashboard
static_dir = Path(__file__).parent / "static"
if static_dir.exists():
    app.mount("/static", StaticFiles(directory=str(static_dir)), name="static")

    @app.get("/", include_in_schema=False)
    def serve_dashboard():
        """Serve the interactive Fraud Copilot investigator dashboard."""
        return FileResponse(
            static_dir / "index.html",
            headers={"Cache-Control": "no-cache, must-revalidate"},
        )
