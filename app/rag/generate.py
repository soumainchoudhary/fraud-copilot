"""RAG answer generation using Google Gemini API.

Constructs a grounded prompt from retrieved case records and uses the
configured Gemini model (default: gemini-2.5-flash) to generate cited answers.
"""
from __future__ import annotations

import os
import threading
import time
from typing import Any

import httpx
import structlog

from app.config import get_settings
from app.security.pii_masker import mask_pii
from app.security.sanitizer import sanitize_context_chunk, sanitize_prompt_text

logger = structlog.get_logger(__name__)

SYSTEM_PROMPT = """You are a fraud investigation assistant. Your job is to answer
questions from investigators about flagged fraud cases.

RULES:
1. Answer ONLY from the provided case records in <context> tags. Do not use external knowledge.
2. If the retrieved cases do not contain enough information to answer the question,
   say "Based on the provided case records, there is insufficient information to answer
   this question." — do not guess or extrapolate.
3. Always cite the case_id for every claim using format [Case: CASE-ID].
4. Be concise and factual. This is for investigation, not conversation.
5. If cases contradict each other, document both sides and cite each Case ID.
6. If asked about accounts, UPI IDs, or risk scores, reference specific values from cases.
"""


def _format_case_context(cases: list[dict[str, Any]], redact_pii: bool = False) -> str:
    """Format retrieved cases as XML-tagged context for clean separation and optional PII redaction."""
    parts = ["<context>"]
    for c in cases:
        risk = c.get("metadata", {}).get("risk_score", c.get("score", "N/A"))
        raw_doc = str(c.get("document", ""))
        if redact_pii:
            raw_doc = mask_pii(raw_doc)
        clean_doc = sanitize_context_chunk(raw_doc)
        clean_id = sanitize_prompt_text(str(c.get("case_id", "")))
        parts.append(
            f'  <case id="{clean_id}" risk="{risk}">'
            f'\n    {clean_doc}\n'
            f'  </case>'
        )
    parts.append("</context>")
    return "\n".join(parts)


_gemini_client: Any | None = None
_cb_lock = threading.Lock()
_cb_failures = 0
_cb_open_until = 0.0
_CB_FAILURE_THRESHOLD = 3
_CB_COOLDOWN_SECONDS = 30.0


def _cb_is_open() -> bool:
    with _cb_lock:
        return time.monotonic() < _cb_open_until


def _cb_record_success() -> None:
    global _cb_failures, _cb_open_until
    with _cb_lock:
        _cb_failures = 0
        _cb_open_until = 0.0


def _cb_record_failure() -> None:
    global _cb_failures, _cb_open_until
    with _cb_lock:
        _cb_failures += 1
        if _cb_failures >= _CB_FAILURE_THRESHOLD:
            _cb_open_until = time.monotonic() + _CB_COOLDOWN_SECONDS


def _get_gemini_client():
    """Lazy-initialize and cache the Gemini client singleton to reuse HTTP/SSL connection pools."""
    global _gemini_client
    if _gemini_client is not None:
        return _gemini_client

    settings = get_settings()
    # Set API key in environment for the SDK
    if settings.gemini_api_key:
        os.environ["GEMINI_API_KEY"] = settings.gemini_api_key

    from google import genai
    _gemini_client = genai.Client()
    return _gemini_client


def _try_ollama_fallback(system_prompt: str, prompt: str) -> str | None:
    """Attempt local Ollama synthesis when configured and cloud LLM is unavailable."""
    settings = get_settings()
    if not settings.ollama_url:
        return None
    try:
        resp = httpx.post(
            f"{settings.ollama_url.rstrip('/')}/api/generate",
            json={
                "model": settings.ollama_model,
                "prompt": f"{system_prompt}\n\n{prompt}",
                "stream": False,
                "options": {"temperature": 0.1},
            },
            timeout=20.0,
        )
        if resp.status_code == 200:
            text = resp.json().get("response", "").strip()
            if text:
                return text
    except Exception as e:
        logger.debug("ollama_fallback_failed", error=str(e))
    return None


def generate_answer(
    query: str,
    retrieved_cases: list[dict[str, Any]],
    graph_context: str = "",
) -> str:
    """Generate a grounded answer with case citations, PII redaction, and graph context."""
    settings = get_settings()

    if not retrieved_cases:
        return (
            "Based on the provided case records, there is insufficient "
            "information to answer this question. No relevant cases were found."
        )

    # Sanitize user input and redact PII from external LLM context when enabled
    safe_query = sanitize_prompt_text(query, max_length=settings.max_query_length)
    context = _format_case_context(retrieved_cases, redact_pii=settings.redact_llm_pii)
    graph_block = f"\n\n<network_context>\n{sanitize_context_chunk(graph_context)}\n</network_context>" if graph_context else ""

    prompt = f"""{context}{graph_block}

<question>
{safe_query}
</question>

Answer the question using ONLY the cases in <context> and <network_context>. Cite every claim with [Case: {{case_id}}]."""

    try:
        if _cb_is_open():
            raise RuntimeError("Gemini circuit breaker open")
        client = _get_gemini_client()
        last_err: Exception | None = None
        interaction = None
        for attempt in range(2):
            try:
                interaction = client.interactions.create(
                    model=settings.gemini_model,
                    system_instruction=SYSTEM_PROMPT,
                    input=prompt,
                    generation_config={
                        "temperature": 0.1,
                        "max_output_tokens": 1024,
                        "thinking_level": "low",
                    },
                )
                _cb_record_success()
                break
            except Exception as retry_err:
                last_err = retry_err
                if attempt == 0:
                    time.sleep(0.25 * (2 ** attempt))
        if interaction is None and last_err is not None:
            _cb_record_failure()
            raise last_err
        answer = interaction.output_text if interaction is not None else ""
        logger.info(
            "answer_generated",
            query=mask_pii(query[:100]),
            num_cases=len(retrieved_cases),
            answer_length=len(answer) if answer else 0,
        )
        return answer or "Failed to generate an answer. Please try again."

    except Exception as e:
        logger.error("generation_failed", error=str(e), query=mask_pii(query[:100]))
        ollama_answer = _try_ollama_fallback(SYSTEM_PROMPT, prompt)
        if ollama_answer:
            return ollama_answer

        # Fallback: return a formatted summary without LLM, respecting PII redaction
        fallback_parts = ["[LLM unavailable — returning raw retrieved cases]\n"]
        for c in retrieved_cases:
            doc_text = str(c.get("document", ""))
            if settings.redact_llm_pii:
                doc_text = mask_pii(doc_text)
            fallback_parts.append(
                f"**[Case: {c['case_id']}]** (score: {c['score']})\n"
                f"{doc_text[:300]}...\n"
            )
        if graph_context:
            safe_graph = mask_pii(graph_context) if settings.redact_llm_pii else graph_context
            fallback_parts.append(f"\n**Network Topology Signals:**\n{safe_graph}")
        return "\n".join(fallback_parts)
