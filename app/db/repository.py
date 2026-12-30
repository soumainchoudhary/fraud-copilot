"""Data access layer for fraud cases, audit logs, and multi-tenant isolation."""
from __future__ import annotations

import hashlib
import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

import structlog
from sqlalchemy import func, or_
from sqlalchemy.orm import Session

from app.db.database import get_session_factory, init_db
from app.db.models import AnalystFeedbackEntity, CaseAuditEventEntity, CaseEntity, UserAccountEntity
from app.models.schemas import CaseStatsResponse, CaseUpdateRequest

logger = structlog.get_logger(__name__)


class CaseRepository:
    """Enterprise repository for fraud cases with multi-tenant filtering and audit trails."""

    def __init__(self, session_factory=None):
        self.session_factory = session_factory or get_session_factory()

    def get_session(self) -> Session:
        return self.session_factory()

    def seed_if_empty(self, seed_file: str | Path = "data/synthetic_cases.json") -> int:
        """Seed the relational database from synthetic cases JSON if empty."""
        init_db()
        path = Path(seed_file)
        if not path.exists():
            logger.warning("seed_file_not_found", path=str(path))
            return 0

        with self.get_session() as session:
            count = session.query(func.count(CaseEntity.id)).scalar() or 0
            if count > 0:
                logger.info("database_already_seeded", count=count)
                return count

            try:
                with open(path, "r", encoding="utf-8") as f:
                    raw_cases = json.load(f)
            except Exception as e:
                logger.error("failed_reading_seed_cases", error=str(e))
                return 0

            entities = []
            for item in raw_cases:
                # Deterministically synthesize device IDs & IPs based on account number and UPI for rich graph linkages
                acc = item.get("account_number", "")
                upi = item.get("upi_id", "")
                h = hashlib.sha256(f"{acc}:{upi}".encode()).hexdigest()
                dev_id = f"DEV-{h[:8].upper()}"
                ip_addr = f"192.168.{(int(h[8:10], 16) % 254) + 1}.{(int(h[10:12], 16) % 254) + 1}"

                entity = CaseEntity(
                    tenant_id="default",
                    case_id=item.get("case_id"),
                    transaction_id=item.get("transaction_id"),
                    customer_id=item.get("customer_id") or f"CUST-{item.get('card_last4', '0000')}",
                    account_holder=item.get("account_holder", ""),
                    account_number=acc,
                    upi_id=upi,
                    card_last4=item.get("card_last4", ""),
                    phone=item.get("phone", ""),
                    email=item.get("email", ""),
                    address=item.get("address", ""),
                    risk_score=float(item.get("risk_score", 0.0)),
                    amount=float(item.get("amount", 0.0)),
                    timestamp=item.get("timestamp", ""),
                    complaint_text=item.get("complaint_text", ""),
                    investigator_notes=item.get("investigator_notes", ""),
                    status=item.get("status", "open"),
                    assigned_to=item.get("assigned_to", "INV-UNASSIGNED"),
                    created_at=item.get("created_at", datetime.now(timezone.utc).isoformat()),
                    updated_at=item.get("created_at", datetime.now(timezone.utc).isoformat()),
                    is_deleted=False,
                )
                entity.linked_accounts = item.get("linked_accounts", [])
                entity.device_ids = [dev_id]
                entity.ip_addresses = [ip_addr]
                entity.tags = ["synthetic", "initial_seed"]
                entity.append_audit_event(
                    action="SEEDED",
                    actor="system",
                    role="ADMIN",
                    details={"source": str(path)},
                )
                entities.append(entity)

            session.add_all(entities)
            session.commit()
            logger.info("database_seeded_successfully", count=len(entities))
            return len(entities)

    def get_case(
        self,
        case_id: str,
        tenant_id: str = "default",
        include_deleted: bool = False,
    ) -> CaseEntity | None:
        """Fetch a single case by case_id within tenant isolation boundary."""
        with self.get_session() as session:
            query = session.query(CaseEntity).filter(
                func.upper(CaseEntity.case_id) == case_id.strip().upper(),
                CaseEntity.tenant_id == tenant_id,
            )
            if not include_deleted:
                query = query.filter(CaseEntity.is_deleted.is_(False))
            return query.first()

    def list_cases(
        self,
        tenant_id: str = "default",
        status: Optional[str] = None,
        search: Optional[str] = None,
        min_risk: Optional[float] = None,
        page: int = 1,
        page_size: int = 20,
        include_deleted: bool = False,
    ) -> tuple[list[CaseEntity], int]:
        """List cases with multi-tenant filtering, pagination, and total count."""
        with self.get_session() as session:
            query = session.query(CaseEntity).filter(CaseEntity.tenant_id == tenant_id)
            if not include_deleted:
                query = query.filter(CaseEntity.is_deleted.is_(False))

            if status and status.lower() != "all":
                query = query.filter(func.lower(CaseEntity.status) == status.strip().lower())

            if min_risk is not None:
                query = query.filter(CaseEntity.risk_score >= min_risk)

            if search:
                s = f"%{search.strip().lower()}%"
                query = query.filter(
                    or_(
                        func.lower(CaseEntity.case_id).like(s),
                        func.lower(CaseEntity.account_holder).like(s),
                        func.lower(CaseEntity.account_number).like(s),
                        func.lower(CaseEntity.upi_id).like(s),
                    )
                )

            total = query.count()
            offset = max(0, (page - 1) * page_size)
            items = query.order_by(CaseEntity.risk_score.desc()).offset(offset).limit(page_size).all()
            return items, total

    def _record_audit_ledger(
        self,
        session: Session,
        tenant_id: str,
        case_id: str,
        action: str,
        actor: str,
        role: str,
        details: dict[str, Any] | None = None,
    ) -> None:
        """Append immutable record to normalized case_audit_events ledger."""
        session.add(
            CaseAuditEventEntity(
                tenant_id=tenant_id,
                case_id=case_id,
                action=action,
                actor=actor,
                role=role,
                details_json=json.dumps(details or {}),
            )
        )

    def create_case_from_alert(
        self,
        transaction_id: str,
        account_number: str,
        account_holder: str,
        counterparty_id: str,
        amount: float,
        risk_score: float,
        device_id: str,
        ip_address: str,
        complaint_text: str,
        investigator_notes: str,
        tenant_id: str = "default",
        tags: list[str] | None = None,
        features_snapshot: dict[str, Any] | None = None,
    ) -> CaseEntity:
        """Create a new fraud case directly from a real-time high-risk scoring alert."""
        init_db()
        now_iso = datetime.now(timezone.utc).isoformat()
        case_id = f"CASE-{uuid.uuid4().hex[:8].upper()}"

        with self.get_session() as session:
            existing = session.query(CaseEntity).filter(
                CaseEntity.transaction_id == transaction_id,
                CaseEntity.tenant_id == tenant_id,
                CaseEntity.is_deleted.is_(False),
            ).first()
            if existing:
                return existing

            entity = CaseEntity(
                tenant_id=tenant_id,
                case_id=case_id,
                transaction_id=transaction_id,
                customer_id=f"CUST-{account_number[-4:]}",
                account_holder=account_holder,
                account_number=account_number,
                upi_id=counterparty_id,
                card_last4=account_number[-4:] if len(account_number) >= 4 else "0000",
                phone="N/A",
                email="N/A",
                address="Captured via Live Telemetry",
                risk_score=float(risk_score),
                amount=float(amount),
                timestamp=now_iso,
                complaint_text=complaint_text,
                investigator_notes=investigator_notes,
                status="escalated" if risk_score >= 0.8 else "open",
                disposition="pending",
                assigned_to="INV-AUTO-TRIAGE",
                created_at=now_iso,
                updated_at=now_iso,
                is_deleted=False,
            )
            entity.linked_accounts = [counterparty_id] if counterparty_id and "@" not in counterparty_id else []
            entity.linked_upis = [counterparty_id] if "@" in counterparty_id else []
            entity.device_ids = [device_id] if device_id else []
            entity.ip_addresses = [ip_address] if ip_address else []
            entity.tags = tags or ["auto_alert"]
            entity.features_snapshot = features_snapshot or {}
            entity.append_audit_event(
                action="AUTO_CASE_CREATED",
                actor="scoring-policy-engine",
                role="SYSTEM",
                details={"transaction_id": transaction_id, "risk_score": round(risk_score, 4)},
            )
            session.add(entity)
            session.flush()  # Ensure parent cases row exists before FK child audit insert
            self._record_audit_ledger(
                session,
                tenant_id=tenant_id,
                case_id=case_id,
                action="AUTO_CASE_CREATED",
                actor="scoring-policy-engine",
                role="SYSTEM",
                details={"transaction_id": transaction_id, "risk_score": round(risk_score, 4)},
            )
            session.commit()
            session.refresh(entity)
            return entity

    def update_case(
        self,
        case_id: str,
        update: CaseUpdateRequest,
        actor: str = "system",
        role: str = "ANALYST_L1",
        tenant_id: str = "default",
        features_snapshot: dict[str, Any] | None = None,
    ) -> CaseEntity | None:
        """Update case record with status/disposition/notes and append immutable audit log."""
        with self.get_session() as session:
            entity = session.query(CaseEntity).filter(
                func.upper(CaseEntity.case_id) == case_id.strip().upper(),
                CaseEntity.tenant_id == tenant_id,
                CaseEntity.is_deleted.is_(False),
            ).first()

            if not entity:
                return None

            diff: dict[str, Any] = {}
            if update.status and update.status != entity.status:
                diff["old_status"] = entity.status
                diff["new_status"] = update.status
                entity.status = update.status

            if update.disposition and update.disposition != entity.disposition:
                diff["old_disposition"] = entity.disposition
                diff["new_disposition"] = update.disposition
                entity.disposition = update.disposition
                if update.disposition in ("confirmed_fraud", "false_positive"):
                    label = 1 if update.disposition == "confirmed_fraud" else 0
                    snap = features_snapshot if (features_snapshot and len(features_snapshot) >= 15) else entity.features_snapshot
                    if not snap or len(snap) < 15:
                        snap = self._derive_case_feature_vector(entity)
                    session.add(
                        AnalystFeedbackEntity(
                            tenant_id=tenant_id,
                            case_id=entity.case_id,
                            transaction_id=entity.transaction_id,
                            disposition=update.disposition,
                            label=label,
                            features_json=json.dumps(snap),
                            actor=actor,
                        )
                    )

            if update.assigned_to and update.assigned_to != entity.assigned_to:
                diff["old_assigned_to"] = entity.assigned_to
                diff["new_assigned_to"] = update.assigned_to
                entity.assigned_to = update.assigned_to

            if update.investigator_notes:
                now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
                new_note = f"[{now_str}] {update.investigator_notes.strip()}"
                diff["note_appended"] = new_note
                existing = entity.investigator_notes
                if existing:
                    entity.investigator_notes = f"{existing} | {new_note}"
                else:
                    entity.investigator_notes = new_note

            entity.updated_at = datetime.now(timezone.utc).isoformat()
            entity.append_audit_event(
                action="CASE_UPDATED",
                actor=actor,
                role=role,
                details=diff,
            )
            self._record_audit_ledger(
                session,
                tenant_id=tenant_id,
                case_id=entity.case_id,
                action="CASE_UPDATED",
                actor=actor,
                role=role,
                details=diff,
            )

            session.commit()
            session.refresh(entity)
            return entity

    def get_feedback_records(self, tenant_id: str = "default", limit: int = 1000) -> list[dict[str, Any]]:
        """Retrieve analyst-adjudicated feedback samples for model retraining."""
        with self.get_session() as session:
            rows = (
                session.query(AnalystFeedbackEntity)
                .filter(AnalystFeedbackEntity.tenant_id == tenant_id)
                .order_by(AnalystFeedbackEntity.created_at.desc())
                .limit(max(1, min(limit, 5000)))
                .all()
            )
            out = []
            for r in rows:
                try:
                    feats = json.loads(r.features_json or "{}")
                except Exception:
                    feats = {}
                out.append({
                    "case_id": r.case_id,
                    "transaction_id": r.transaction_id,
                    "disposition": r.disposition,
                    "label": r.label,
                    "features": feats,
                    "created_at": r.created_at,
                })
            return out

    def soft_delete_case(
        self,
        case_id: str,
        actor: str = "admin",
        role: str = "ADMIN",
        tenant_id: str = "default",
    ) -> bool:
        """Soft-delete a case record while preserving compliance audit history."""
        with self.get_session() as session:
            entity = session.query(CaseEntity).filter(
                func.upper(CaseEntity.case_id) == case_id.strip().upper(),
                CaseEntity.tenant_id == tenant_id,
                CaseEntity.is_deleted.is_(False),
            ).first()

            if not entity:
                return False

            entity.is_deleted = True
            entity.updated_at = datetime.now(timezone.utc).isoformat()
            entity.append_audit_event(
                action="CASE_DELETED_SOFT",
                actor=actor,
                role=role,
                details={"reason": "Admin soft delete request"},
            )
            self._record_audit_ledger(
                session,
                tenant_id=tenant_id,
                case_id=entity.case_id,
                action="CASE_DELETED_SOFT",
                actor=actor,
                role=role,
                details={"reason": "Admin soft delete request"},
            )
            session.commit()
            return True

    def _derive_case_feature_vector(self, entity: CaseEntity) -> dict[str, float]:
        """Construct a baseline 20-feature vector when a legacy case lacks a stored telemetry snapshot."""
        import math

        amt = max(1.0, float(entity.amount or 0.0))
        try:
            dt = datetime.fromisoformat(str(entity.timestamp or "").replace("Z", "+00:00"))
        except Exception:
            dt = datetime.now(timezone.utc)
        hour_f = dt.hour + dt.minute / 60.0
        tags = set(entity.tags or [])
        return {
            "amount": amt,
            "log_amount": round(math.log1p(amt), 6),
            "hour_sin": round(math.sin(2.0 * math.pi * hour_f / 24.0), 6),
            "hour_cos": round(math.cos(2.0 * math.pi * hour_f / 24.0), 6),
            "is_night_txn": 1.0 if (dt.hour < 5 or dt.hour >= 23) else 0.0,
            "txns_1h": 3.0 if float(entity.risk_score or 0.0) >= 0.7 else 1.0,
            "txns_24h": float(max(1, len(entity.linked_accounts or []) + 1)),
            "amount_sum_1h": amt,
            "amount_sum_24h": amt,
            "amount_ratio_vs_avg": 5.0 if float(entity.risk_score or 0.0) >= 0.75 else 1.2,
            "unique_devices_7d": float(max(1, len(entity.device_ids or []))),
            "unique_ips_7d": float(max(1, len(entity.ip_addresses or []))),
            "unique_recipients_24h": float(max(1, len(entity.linked_accounts or []) + 1)),
            "is_new_device": 1.0 if float(entity.risk_score or 0.0) >= 0.7 else 0.0,
            "is_new_ip": 1.0 if float(entity.risk_score or 0.0) >= 0.65 else 0.0,
            "is_new_recipient": 1.0,
            "time_since_last_txn_sec": 120.0 if float(entity.risk_score or 0.0) >= 0.75 else 14400.0,
            "geo_velocity_kmh": 1500.0 if "IMPOSSIBLE_TRAVEL_GEO" in tags else 15.0,
            "mcc_risk_weight": 0.85 if "crypto_exchange" in tags else 0.45,
            "rail_risk_weight": 0.80 if "wire" in tags else 0.55,
        }

    def record_sar_filing(
        self,
        case_id: str,
        jurisdiction: str,
        export_format: str,
        redact_pii: bool,
        actor: str,
        role: str,
        tenant_id: str = "default",
    ) -> None:
        """Record regulatory SAR/STR generation in both case audit_trail and immutable ledger."""
        with self.get_session() as session:
            entity = session.query(CaseEntity).filter(
                func.upper(CaseEntity.case_id) == case_id.strip().upper(),
                CaseEntity.tenant_id == tenant_id,
                CaseEntity.is_deleted.is_(False),
            ).first()
            if not entity:
                return
            details = {
                "jurisdiction": jurisdiction,
                "format": export_format,
                "redact_pii": bool(redact_pii),
            }
            entity.append_audit_event(action="SAR_GENERATED", actor=actor, role=role, details=details)
            self._record_audit_ledger(
                session,
                tenant_id=tenant_id,
                case_id=entity.case_id,
                action="SAR_GENERATED",
                actor=actor,
                role=role,
                details=details,
            )
            session.commit()

    def get_case_stats(self, tenant_id: str = "default") -> CaseStatsResponse:
        """Compute aggregated status and risk metrics across non-deleted cases."""
        with self.get_session() as session:
            base_q = session.query(CaseEntity).filter(
                CaseEntity.tenant_id == tenant_id,
                CaseEntity.is_deleted.is_(False),
            )

            total = base_q.count()
            if total == 0:
                return CaseStatsResponse(
                    total_cases=0,
                    open_cases=0,
                    escalated_cases=0,
                    under_review_cases=0,
                    resolved_cases=0,
                    average_risk_score=0.0,
                )

            open_count = base_q.filter(CaseEntity.status == "open").count()
            escalated_count = base_q.filter(CaseEntity.status == "escalated").count()
            under_review_count = base_q.filter(CaseEntity.status == "under_review").count()
            resolved_count = base_q.filter(CaseEntity.status.in_(["resolved", "closed"])).count()

            avg_risk = session.query(func.avg(CaseEntity.risk_score)).filter(
                CaseEntity.tenant_id == tenant_id,
                CaseEntity.is_deleted.is_(False),
            ).scalar() or 0.0

            return CaseStatsResponse(
                total_cases=total,
                open_cases=open_count,
                escalated_cases=escalated_count,
                under_review_cases=under_review_count,
                resolved_cases=resolved_count,
                average_risk_score=round(float(avg_risk), 4),
            )

    def get_all_active_cases_dict(self, tenant_id: str = "default", limit: int = 5000) -> list[dict[str, Any]]:
        """Return active non-deleted cases as dicts (bounded for graph and retrieval indexing)."""
        with self.get_session() as session:
            entities = (
                session.query(CaseEntity)
                .filter(
                    CaseEntity.tenant_id == tenant_id,
                    CaseEntity.is_deleted.is_(False),
                )
                .order_by(CaseEntity.created_at.desc())
                .limit(max(1, min(limit, 10000)))
                .all()
            )
            return [e.to_dict() for e in entities]

    def list_cases_for_account(
        self,
        account_number: str,
        tenant_id: str = "default",
        limit: int = 200,
    ) -> list[CaseEntity]:
        """Return active cases scoped strictly to a specific customer's account number."""
        with self.get_session() as session:
            return (
                session.query(CaseEntity)
                .filter(
                    CaseEntity.tenant_id == tenant_id,
                    CaseEntity.account_number == account_number,
                    CaseEntity.is_deleted.is_(False),
                )
                .order_by(CaseEntity.created_at.desc())
                .limit(max(1, min(limit, 1000)))
                .all()
            )

    def seed_users_if_empty(self) -> int:
        """Seed default role-based demo accounts only in non-production with demo login enabled."""
        init_db()
        from app.config import get_settings
        from app.security.auth import hash_password

        settings = get_settings()
        if settings.environment.strip().lower() == "production" or not settings.enable_demo_login:
            return 0

        with self.get_session() as session:
            count = session.query(func.count(UserAccountEntity.id)).scalar() or 0
            if count > 0:
                return count

            seed_specs = [
                ("user-customer", "customer@fraudcopilot.local", "Jackson Clark", "USER", "Cardholder / Normal User", "051204618723", "user123"),
                ("user-analyst", "analyst@fraudcopilot.local", "Priya Nair", "ANALYST_L1", "Tier-1 Triage Analyst", None, "analyst123"),
                ("user-investigator", "investigator@fraudcopilot.local", "Rohan Mehta", "INVESTIGATOR_L2", "Senior Fraud Investigator", None, "investigator123"),
                ("user-compliance", "compliance@fraudcopilot.local", "Ananya Rao", "COMPLIANCE_OFFICER", "BSA / FIU-IND Compliance Officer", None, "compliance123"),
                ("user-admin", "admin@fraudcopilot.local", "Vikram Kapoor", "ADMIN", "Platform & Risk Administrator", None, "admin123"),
            ]
            users = [
                UserAccountEntity(
                    user_id=uid,
                    email=email,
                    display_name=name,
                    role=role,
                    role_title=title,
                    tenant_id="default",
                    account_number=acct,
                    password_hash=hash_password(raw_pw),
                    is_active=True,
                )
                for uid, email, name, role, title, acct, raw_pw in seed_specs
            ]
            session.add_all(users)
            session.commit()
            return len(users)

    def get_user_by_email(self, email: str) -> UserAccountEntity | None:
        self.seed_users_if_empty()
        with self.get_session() as session:
            return session.query(UserAccountEntity).filter(
                func.lower(UserAccountEntity.email) == email.strip().lower(),
                UserAccountEntity.is_active.is_(True),
            ).first()

    def get_user_by_id(self, user_id: str) -> UserAccountEntity | None:
        self.seed_users_if_empty()
        with self.get_session() as session:
            return session.query(UserAccountEntity).filter(
                UserAccountEntity.user_id == user_id,
                UserAccountEntity.is_active.is_(True),
            ).first()

    def list_users(self, tenant_id: str = "default", limit: int = 500) -> list[UserAccountEntity]:
        self.seed_users_if_empty()
        with self.get_session() as session:
            return (
                session.query(UserAccountEntity)
                .filter(UserAccountEntity.tenant_id == tenant_id, UserAccountEntity.is_active.is_(True))
                .order_by(UserAccountEntity.id.asc())
                .limit(max(1, min(limit, 2000)))
                .all()
            )


# Singleton instance
repository = CaseRepository()
