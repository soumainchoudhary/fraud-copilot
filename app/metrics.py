"""Lightweight, thread-safe Prometheus metrics registry for Fraud Copilot."""
import threading
from collections import defaultdict

_LATENCY_BUCKETS = (0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0)


class MetricsRegistry:
    """Thread-safe Prometheus metrics accumulator with latency histograms & HTTP status counts."""

    def __init__(self):
        self._lock = threading.Lock()
        self._scored_clean = 0
        self._scored_flagged = 0
        self._score_latency_sum = 0.0
        self._score_latency_count = 0
        self._latency_buckets: dict[float, int] = {b: 0 for b in _LATENCY_BUCKETS}
        self._http_requests: dict[tuple[str, str], int] = defaultdict(int)
        self._rag_queries = 0
        self._rate_limit_blocks = 0
        self._case_updates = 0

    def inc_http_request(self, method: str, status_code: int) -> None:
        """Increment HTTP request counter grouped by method and status code class."""
        status_class = f"{status_code // 100}xx"
        with self._lock:
            self._http_requests[(method.upper(), status_class)] += 1

    def inc_scored(self, flagged: bool, latency_seconds: float = 0.0) -> None:
        """Increment transaction scoring counters and latency histogram buckets."""
        safe_latency = max(0.0, latency_seconds)
        with self._lock:
            if flagged:
                self._scored_flagged += 1
            else:
                self._scored_clean += 1
            self._score_latency_sum += safe_latency
            self._score_latency_count += 1
            for b in _LATENCY_BUCKETS:
                if safe_latency <= b:
                    self._latency_buckets[b] += 1

    def inc_rag_query(self) -> None:
        """Increment RAG investigation queries counter."""
        with self._lock:
            self._rag_queries += 1

    def inc_rate_limit_block(self) -> None:
        """Increment rate limit rejections counter."""
        with self._lock:
            self._rate_limit_blocks += 1

    def inc_case_update(self) -> None:
        """Increment case updates counter."""
        with self._lock:
            self._case_updates += 1

    def export_text(self) -> str:
        """Render metrics in Prometheus text exposition format (version 0.0.4)."""
        with self._lock:
            lines = [
                "# HELP fraud_transactions_scored_total Total number of transactions scored by model",
                "# TYPE fraud_transactions_scored_total counter",
                f'fraud_transactions_scored_total{{status="flagged"}} {self._scored_flagged}',
                f'fraud_transactions_scored_total{{status="clean"}} {self._scored_clean}',
                "",
                "# HELP fraud_scoring_latency_seconds Histogram of scoring latency in seconds",
                "# TYPE fraud_scoring_latency_seconds histogram",
            ]
            for b in _LATENCY_BUCKETS:
                lines.append(f'fraud_scoring_latency_seconds_bucket{{le="{b}"}} {self._latency_buckets[b]}')
            lines.extend([
                f'fraud_scoring_latency_seconds_bucket{{le="+Inf"}} {self._score_latency_count}',
                f"fraud_scoring_latency_seconds_sum {round(self._score_latency_sum, 6)}",
                f"fraud_scoring_latency_seconds_count {self._score_latency_count}",
                "",
                "# HELP fraud_http_requests_total Total HTTP requests by method and status class",
                "# TYPE fraud_http_requests_total counter",
            ])
            for (method, status_class), count in sorted(self._http_requests.items()):
                lines.append(f'fraud_http_requests_total{{method="{method}",status_class="{status_class}"}} {count}')
            lines.extend([
                "",
                "# HELP fraud_rag_queries_total Total natural-language RAG investigation queries",
                "# TYPE fraud_rag_queries_total counter",
                f"fraud_rag_queries_total {self._rag_queries}",
                "",
                "# HELP fraud_rate_limit_rejections_total Total requests rejected by sliding window rate limiter (HTTP 429)",
                "# TYPE fraud_rate_limit_rejections_total counter",
                f"fraud_rate_limit_rejections_total {self._rate_limit_blocks}",
                "",
                "# HELP fraud_cases_updated_total Total forensic cases updated or resolved",
                "# TYPE fraud_cases_updated_total counter",
                f"fraud_cases_updated_total {self._case_updates}",
                "",
            ])
            return "\n".join(lines)


# Singleton metrics instance
metrics = MetricsRegistry()
