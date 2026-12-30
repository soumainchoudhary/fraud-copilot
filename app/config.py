"""Application configuration via pydantic-settings.

Loads settings from environment variables and .env file.
No hardcoded keys or paths — everything is configurable.
"""
from functools import lru_cache
from typing import List

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Application settings loaded from environment variables."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
    )

    # --- Model ---
    model_path: str = "models/xgboost_fraud_v1.joblib"
    model_sha256: str = ""
    model_version: str = "xgboost-v1"
    flag_threshold: float = 0.5
    payment_model_path: str = "models/payment_xgb_v2.joblib"
    payment_model_sha256: str = ""
    payment_model_version: str = "payment-xgb-v2"
    challenge_threshold: float = 0.35
    block_threshold: float = 0.75

    # --- Gemini / Local LLM ---
    gemini_api_key: str = ""
    gemini_model: str = "gemini-2.5-flash"
    ollama_url: str = ""
    ollama_model: str = "llama3.2"
    redact_llm_pii: bool = True

    # --- ChromaDB ---
    chroma_persist_dir: str = "data/chroma_db"
    auto_ingest_on_startup: bool = True

    # --- Database & Redis ---
    database_url: str = "sqlite:///data/fraud_copilot.db"
    redis_url: str = ""

    # --- Security & Auth ---
    environment: str = "development"
    api_key: str = ""  # If set, enables API Key / JWT enforcement on /score, /ask, /cases
    auth_secret_key: str = "fraud-copilot-dev-jwt-secret-change-in-prod"
    enable_demo_login: bool = True
    trust_proxy_headers: bool = False
    allowed_origins: str = "http://localhost:8000,http://127.0.0.1:8000"
    rate_limit_per_minute: int = 120
    ask_rate_limit_per_minute: int = 30
    enable_security_headers: bool = True
    max_query_length: int = 1000

    # --- Logging & Observability ---
    log_level: str = "INFO"
    sentry_dsn: str = ""

    @property
    def cors_origins(self) -> List[str]:
        """Parse allowed origins from comma-separated string."""
        if not self.allowed_origins:
            return ["http://localhost:8000", "http://127.0.0.1:8000"]
        return [origin.strip() for origin in self.allowed_origins.split(",") if origin.strip()]


@lru_cache
def get_settings() -> Settings:
    """Get cached application settings singleton."""
    return Settings()
