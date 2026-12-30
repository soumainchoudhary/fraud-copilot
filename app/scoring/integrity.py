"""SHA-256 integrity verification helper for serialized ML model artifacts."""
from __future__ import annotations

import hashlib
import hmac
from pathlib import Path


def verify_artifact_sha256(path: Path, expected_sha256: str) -> None:
    """Verify a model artifact's SHA-256 digest before deserialization.

    If expected_sha256 is empty, verification is skipped (dev/unpinned mode).
    If set and mismatched, raises RuntimeError to block tampered pickle loads.
    """
    expected = expected_sha256.strip().lower()
    if not expected:
        return

    hasher = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            hasher.update(chunk)
    actual = hasher.hexdigest().lower()

    if not hmac.compare_digest(actual, expected):
        raise RuntimeError(
            f"Model artifact integrity check failed for {path.name}: SHA-256 mismatch."
        )
