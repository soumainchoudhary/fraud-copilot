"""RAG investigation assistant endpoint."""
import threading
import time
import uuid

import structlog
from fastapi import APIRouter, Depends, Request

from app.graph.graph_service import get_graph_service
from app.metrics import metrics
from app.models.schemas import AskRequest, AskResponse, Source
from app.rag.generate import generate_answer
from app.rag.hybrid_retriever import hybrid_retrieve as retrieve
from app.security.pii_masker import mask_pii
from app.security.rbac import UserRole, get_current_role, require_role, resolve_tenant_id

logger = structlog.get_logger(__name__)
_answer_cache_lock = threading.Lock()
_answer_cache: dict[tuple[str, bool, int, str], tuple[float, AskResponse]] = {}
_ANSWER_CACHE_TTL_SECONDS = 300.0
_ANSWER_CACHE_MAX_SIZE = 128
router = APIRouter(
    tags=["rag"],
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


def _build_graph_context(retrieved: list[dict]) -> str:
    """Summarize 2-hop NetworkX entity connections and mule rings for retrieved cases."""
    if not retrieved:
        return ""
    try:
        graph_svc = get_graph_service()
        if graph_svc.graph.number_of_nodes() == 0:
            return ""
        rings = graph_svc.detect_mule_rings(min_cases=2)
        lines: list[str] = []
        for item in retrieved[:5]:
            cid = item.get("case_id", "")
            sub = graph_svc.get_subgraph_for_case(cid, hops=2)
            metrics_info = sub.get("metrics", {})
            related_cases = [
                n["label"] for n in sub.get("nodes", [])
                if n.get("type") == "case" and n.get("label") != cid
            ]
            matching_rings = [
                r for r in rings
                if cid.upper() in [c.upper() for c in r.get("linked_cases", [])]
            ]
            if related_cases or matching_rings:
                ring_desc = "; ".join(
                    f"{r['ring_classification']} hub {r['hub_label']} ({r['case_count']} cases)"
                    for r in matching_rings[:2]
                )
                lines.append(
                    f"- [Case: {cid}] graph nodes={metrics_info.get('total_nodes', 0)}, "
                    f"shared_hubs={metrics_info.get('shared_entities', 0)}, "
                    f"connected_cases={related_cases or 'none'}"
                    + (f", mule_rings=[{ring_desc}]" if ring_desc else "")
                )
        return "\n".join(lines)
    except Exception:
        return ""


@router.post("/ask", response_model=AskResponse)
def ask(
    ask_req: AskRequest,
    request: Request = None,
    current_role: str = Depends(get_current_role),
) -> AskResponse:
    """Ask a natural-language question about flagged fraud cases.

    Retrieves relevant case records from Hybrid RAG (BM25 + ChromaDB), enforces
    tenant isolation and role-based PII redaction, then synthesizes a cited answer.
    """
    request_id = str(uuid.uuid4())
    start_time = time.perf_counter()
    metrics.inc_rag_query()

    effective_tenant = resolve_tenant_id(request, "default") if request is not None else "default"
    redact_for_role = current_role == UserRole.ANALYST_L1.value

    logger.info(
        "ask_request",
        request_id=request_id,
        query=mask_pii(ask_req.query[:200]),
        top_k=ask_req.top_k,
        role=current_role,
    )

    # 0. Check short-TTL tenant- & role-scoped answer cache to reduce redundant LLM costs
    cache_key = (effective_tenant, redact_for_role, ask_req.top_k, ask_req.query.strip().lower())
    now_mono = time.monotonic()
    with _answer_cache_lock:
        cached = _answer_cache.get(cache_key)
        if cached and now_mono < cached[0]:
            return cached[1]
        if cached:
            _answer_cache.pop(cache_key, None)

    # 1. Retrieve top-k cases scoped to tenant boundary (pushed down to ChromaDB & cache key)
    retrieved_raw = retrieve(query=ask_req.query, top_k=ask_req.top_k, tenant_id=effective_tenant)
    retrieved = [
        r for r in retrieved_raw
        if str(r.get("metadata", {}).get("tenant_id", "default")) == effective_tenant
    ]

    # Mask PII before passing into LLM or returning snippets for L1 triage analysts
    if redact_for_role:
        retrieved = [
            {**r, "document": mask_pii(str(r.get("document", "")))}
            for r in retrieved
        ]

    # 2. Enrich with live 2-hop NetworkX graph topology (for default tenant graph)
    graph_ctx = _build_graph_context(retrieved) if effective_tenant == "default" else ""

    # 3. Generate answer with citations (single call with optional graph_context)
    answer = generate_answer(query=ask_req.query, retrieved_cases=retrieved, graph_context=graph_ctx)

    # 4. Build Source objects with role-scoped PII masking
    sources = [
        Source(
            case_id=r["case_id"],
            snippet=(mask_pii(r["document"]) if redact_for_role else r["document"])[:500],
            score=r["score"],
        )
        for r in retrieved
    ]

    resp = AskResponse(answer=answer, sources=sources)
    if retrieved and not answer.startswith("[LLM unavailable"):
        with _answer_cache_lock:
            if len(_answer_cache) >= _ANSWER_CACHE_MAX_SIZE:
                _answer_cache.pop(next(iter(_answer_cache)))
            _answer_cache[cache_key] = (now_mono + _ANSWER_CACHE_TTL_SECONDS, resp)

    latency_ms = (time.perf_counter() - start_time) * 1000
    logger.info(
        "ask_response",
        request_id=request_id,
        num_sources=len(sources),
        answer_length=len(answer),
        latency_ms=round(latency_ms, 2),
    )

    return resp
