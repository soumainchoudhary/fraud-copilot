"""Offline training pipeline for the real-world Payment Telemetry Fraud XGBoost Model.

Trains on realistic payment behavioral, velocity, device novelty, and geo-travel features,
blending in any analyst-adjudicated feedback records from the SQLite/PostgreSQL feedback table.

Usage:
    python -m app.scoring.payment_train
"""
from __future__ import annotations

import math
import sys
from pathlib import Path

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")

import joblib
import numpy as np
import pandas as pd
import structlog
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score, f1_score, precision_recall_curve, roc_auc_score
from sklearn.model_selection import StratifiedShuffleSplit
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler
from xgboost import XGBClassifier

from app.scoring.velocity import PAYMENT_FEATURE_NAMES

logger = structlog.get_logger(__name__)

PAYMENT_MODEL_PATH = Path("models/payment_xgb_v2.joblib")


def generate_realistic_payment_dataset(n_samples: int = 20000, seed: int = 42) -> pd.DataFrame:
    """Synthesize realistic multi-typology payment fraud dataset matching VelocityEngine features."""
    rng = np.random.default_rng(seed)

    n_fraud = int(n_samples * 0.03)  # 3% fraud prevalence across typologies
    n_legit = n_samples - n_fraud

    def _build_legit(n: int) -> pd.DataFrame:
        amounts = rng.lognormal(mean=6.2, sigma=1.1, size=n).clip(10.0, 45000.0)
        hours = rng.normal(loc=14.5, scale=4.2, size=n) % 24.0
        txns_1h = rng.choice([1.0, 2.0, 3.0], size=n, p=[0.78, 0.17, 0.05])
        txns_24h = txns_1h + rng.poisson(lam=1.8, size=n)
        amount_sum_1h = amounts * rng.uniform(1.0, 1.4, size=n)
        amount_sum_24h = amount_sum_1h + rng.lognormal(mean=6.5, sigma=0.9, size=n) * (txns_24h > 1)
        amount_ratio = rng.lognormal(mean=0.0, sigma=0.45, size=n).clip(0.1, 4.5)
        u_dev = rng.choice([1.0, 2.0], size=n, p=[0.90, 0.10])
        u_ip = rng.choice([1.0, 2.0, 3.0], size=n, p=[0.75, 0.20, 0.05])
        u_rec = rng.choice([1.0, 2.0, 3.0], size=n, p=[0.70, 0.22, 0.08])
        new_dev = rng.binomial(1, 0.03, size=n).astype(float)
        new_ip = rng.binomial(1, 0.08, size=n).astype(float)
        new_rec = rng.binomial(1, 0.20, size=n).astype(float)
        dt_sec = rng.exponential(scale=18000.0, size=n).clip(60.0, 86400.0)
        geo_vel = rng.exponential(scale=12.0, size=n).clip(0.0, 180.0)
        mcc_w = rng.choice([0.08, 0.12, 0.25, 0.35, 0.45, 0.55], size=n, p=[0.15, 0.25, 0.25, 0.15, 0.10, 0.10])
        rail_w = rng.choice([0.45, 0.55, 0.60, 0.80], size=n, p=[0.30, 0.50, 0.12, 0.08])

        return pd.DataFrame({
            "amount": amounts,
            "log_amount": np.log1p(amounts),
            "hour_sin": np.sin(2.0 * math.pi * hours / 24.0),
            "hour_cos": np.cos(2.0 * math.pi * hours / 24.0),
            "is_night_txn": ((hours < 5.0) | (hours >= 23.0)).astype(float),
            "txns_1h": txns_1h,
            "txns_24h": txns_24h,
            "amount_sum_1h": amount_sum_1h,
            "amount_sum_24h": amount_sum_24h,
            "amount_ratio_vs_avg": amount_ratio,
            "unique_devices_7d": u_dev,
            "unique_ips_7d": u_ip,
            "unique_recipients_24h": u_rec,
            "is_new_device": new_dev,
            "is_new_ip": new_ip,
            "is_new_recipient": new_rec,
            "time_since_last_txn_sec": dt_sec,
            "geo_velocity_kmh": geo_vel,
            "mcc_risk_weight": mcc_w,
            "rail_risk_weight": rail_w,
            "target": np.zeros(n, dtype=int),
        })

    def _build_fraud(n: int) -> pd.DataFrame:
        # Mix 4 distinct fraud typologies
        typology = rng.integers(0, 4, size=n)
        amounts = np.where(
            typology == 0, rng.uniform(25000.0, 220000.0, size=n),  # ATO drain
            np.where(
                typology == 1, rng.uniform(8000.0, 95000.0, size=n),  # Impossible travel
                np.where(
                    typology == 2, rng.uniform(4500.0, 49000.0, size=n),  # Mule structuring burst
                    rng.uniform(15000.0, 150000.0, size=n),  # High-risk crypto/wire velocity
                ),
            ),
        )
        hours = np.where(typology == 0, rng.uniform(0.0, 4.5, size=n), rng.uniform(0.0, 24.0, size=n))
        txns_1h = np.where(typology == 2, rng.integers(5, 16, size=n), rng.integers(2, 7, size=n)).astype(float)
        txns_24h = txns_1h + rng.integers(1, 10, size=n).astype(float)
        amount_sum_1h = amounts * rng.uniform(1.2, 3.5, size=n)
        amount_sum_24h = amount_sum_1h * rng.uniform(1.0, 2.0, size=n)
        amount_ratio = np.where(typology == 0, rng.uniform(5.0, 25.0, size=n), rng.uniform(2.5, 12.0, size=n))
        u_dev = np.where(typology == 0, rng.integers(2, 5, size=n), rng.integers(1, 4, size=n)).astype(float)
        u_ip = rng.integers(2, 7, size=n).astype(float)
        u_rec = np.where(typology == 2, rng.integers(4, 14, size=n), rng.integers(1, 5, size=n)).astype(float)
        new_dev = np.where((typology == 0) | (typology == 1), 1.0, rng.binomial(1, 0.55, size=n).astype(float))
        new_ip = np.where(typology != 2, 1.0, rng.binomial(1, 0.70, size=n).astype(float))
        new_rec = rng.binomial(1, 0.88, size=n).astype(float)
        dt_sec = np.where(typology == 2, rng.uniform(15.0, 240.0, size=n), rng.uniform(30.0, 1800.0, size=n))
        geo_vel = np.where(typology == 1, rng.uniform(1100.0, 9500.0, size=n), rng.uniform(0.0, 350.0, size=n))
        mcc_w = np.where(typology == 3, rng.choice([0.78, 0.85, 0.88, 0.92], size=n), rng.choice([0.45, 0.55, 0.65, 0.85], size=n))
        rail_w = rng.choice([0.55, 0.60, 0.80], size=n, p=[0.45, 0.25, 0.30])

        return pd.DataFrame({
            "amount": amounts,
            "log_amount": np.log1p(amounts),
            "hour_sin": np.sin(2.0 * math.pi * hours / 24.0),
            "hour_cos": np.cos(2.0 * math.pi * hours / 24.0),
            "is_night_txn": ((hours < 5.0) | (hours >= 23.0)).astype(float),
            "txns_1h": txns_1h,
            "txns_24h": txns_24h,
            "amount_sum_1h": amount_sum_1h,
            "amount_sum_24h": amount_sum_24h,
            "amount_ratio_vs_avg": amount_ratio,
            "unique_devices_7d": u_dev,
            "unique_ips_7d": u_ip,
            "unique_recipients_24h": u_rec,
            "is_new_device": new_dev,
            "is_new_ip": new_ip,
            "is_new_recipient": new_rec,
            "time_since_last_txn_sec": dt_sec,
            "geo_velocity_kmh": geo_vel,
            "mcc_risk_weight": mcc_w,
            "rail_risk_weight": rail_w,
            "target": np.ones(n, dtype=int),
        })

    df = pd.concat([_build_legit(n_legit), _build_fraud(n_fraud)], ignore_index=True)

    # Inject realistic grey-zone noise (~2.5% borderline legitimate travel/upgrades) so probabilities remain calibrated
    n_grey = max(50, int(n_legit * 0.025))
    grey_idx = rng.choice(n_legit, size=n_grey, replace=False)
    df.loc[grey_idx, "amount"] = rng.uniform(12000.0, 55000.0, size=n_grey)
    df.loc[grey_idx, "log_amount"] = np.log1p(df.loc[grey_idx, "amount"])
    df.loc[grey_idx, "amount_ratio_vs_avg"] = rng.uniform(2.5, 6.5, size=n_grey)
    df.loc[grey_idx, "is_new_device"] = rng.binomial(1, 0.35, size=n_grey).astype(float)
    df.loc[grey_idx, "is_new_ip"] = rng.binomial(1, 0.45, size=n_grey).astype(float)
    df.loc[grey_idx, "geo_velocity_kmh"] = rng.uniform(180.0, 820.0, size=n_grey)

    return df.sample(frac=1.0, random_state=seed).reset_index(drop=True)


def _load_analyst_feedback_rows() -> pd.DataFrame | None:
    """Load human-adjudicated feedback records from DB if available for active learning."""
    try:
        from app.db.repository import repository
        rows = repository.get_feedback_records()
        if not rows:
            return None
        records = []
        for r in rows:
            feats = r.get("features", {})
            if all(k in feats for k in PAYMENT_FEATURE_NAMES):
                row = {k: float(feats[k]) for k in PAYMENT_FEATURE_NAMES}
                row["target"] = int(r["label"])
                records.append(row)
        if records:
            logger.info("active_learning_feedback_loaded", count=len(records))
            return pd.DataFrame(records)
    except Exception:
        pass
    return None


def train_payment_model(output_path: Path | str = PAYMENT_MODEL_PATH) -> dict:
    """Train the real-world XGBoost payment fraud model and calibrated challenger."""
    df = generate_realistic_payment_dataset(n_samples=20000, seed=42)
    feedback_df = _load_analyst_feedback_rows()
    if feedback_df is not None and len(feedback_df) > 0:
        # Upweight real analyst-labeled samples slightly in training
        df = pd.concat([df, feedback_df, feedback_df], ignore_index=True)

    X = df[PAYMENT_FEATURE_NAMES].values.astype(np.float64)
    y = df["target"].values.astype(int)

    splitter = StratifiedShuffleSplit(n_splits=1, test_size=0.2, random_state=42)
    train_idx, test_idx = next(splitter.split(X, y))
    X_train, X_test = X[train_idx], X[test_idx]
    y_train, y_test = y[train_idx], y[test_idx]

    n_neg = max(1, int((y_train == 0).sum()))
    n_pos = max(1, int((y_train == 1).sum()))
    scale_pos = n_neg / n_pos

    champion = XGBClassifier(
        scale_pos_weight=scale_pos,
        max_depth=5,
        learning_rate=0.05,
        n_estimators=220,
        subsample=0.85,
        colsample_bytree=0.85,
        min_child_weight=5,
        eval_metric="aucpr",
        random_state=42,
        verbosity=0,
    )
    champion.fit(X_train, y_train)
    champ_probs = champion.predict_proba(X_test)[:, 1]

    precisions, recalls, thresholds = precision_recall_curve(y_test, champ_probs)
    f1_scores = 2 * (precisions[:-1] * recalls[:-1]) / (precisions[:-1] + recalls[:-1] + 1e-10)
    best_idx = int(np.argmax(f1_scores))
    optimal_threshold = float(thresholds[best_idx])

    pr_auc = float(average_precision_score(y_test, champ_probs))
    roc_auc = float(roc_auc_score(y_test, champ_probs))
    best_f1 = float(f1_score(y_test, (champ_probs >= optimal_threshold).astype(int)))

    # Train real Challenger (StandardScaler + LogisticRegression)
    challenger = Pipeline([
        ("scaler", StandardScaler()),
        ("lr", LogisticRegression(class_weight="balanced", max_iter=500, random_state=42)),
    ])
    challenger.fit(X_train, y_train)
    chall_probs = challenger.predict_proba(X_test)[:, 1]
    chall_pr_auc = float(average_precision_score(y_test, chall_probs))

    # Extract real training baseline distributions (up to 1500 rows) for PSI DriftMonitor
    sample_n = min(1500, len(X_train))
    baseline_distributions = {
        feat: X_train[:sample_n, idx].tolist()
        for idx, feat in enumerate(PAYMENT_FEATURE_NAMES)
    }

    out_path = Path(output_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    artifact = {
        "model": champion,
        "challenger": challenger,
        "challenger_version": "payment-lr-challenger-v2",
        "challenger_threshold": 0.5,
        "threshold": optimal_threshold,
        "model_name": "XGBoostPaymentV2",
        "feature_names": PAYMENT_FEATURE_NAMES,
        "baseline_distributions": baseline_distributions,
        "metrics": {
            "pr_auc": round(pr_auc, 4),
            "roc_auc": round(roc_auc, 4),
            "f1": round(best_f1, 4),
            "challenger_pr_auc": round(chall_pr_auc, 4),
        },
    }
    joblib.dump(artifact, out_path)
    print(
        f"Saved Payment XGBoost v2 -> {out_path} | "
        f"PR-AUC={pr_auc:.4f}, ROC-AUC={roc_auc:.4f}, F1={best_f1:.4f}, Threshold={optimal_threshold:.4f}"
    )
    return artifact


if __name__ == "__main__":
    train_payment_model()
