"""Add composite tenant indexes and foreign key constraints.

Revision ID: 0002_constraints_and_indexes
Revises: 0001_initial_schema
Create Date: 2026-12-30
"""
from __future__ import annotations

from typing import Sequence, Union

from alembic import op

revision: str = "0002_constraints_and_indexes"
down_revision: Union[str, None] = "0001_initial_schema"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_index("ix_cases_tenant_account", "cases", ["tenant_id", "account_number"])
    op.create_index("ix_audit_tenant_case", "case_audit_events", ["tenant_id", "case_id"])
    op.create_index("ix_feedback_tenant_case", "analyst_feedback", ["tenant_id", "case_id"])

    with op.batch_alter_table("case_audit_events") as batch_op:
        batch_op.create_foreign_key(
            "fk_case_audit_events_case_id",
            "cases",
            ["case_id"],
            ["case_id"],
            ondelete="CASCADE",
        )
    with op.batch_alter_table("analyst_feedback") as batch_op:
        batch_op.create_foreign_key(
            "fk_analyst_feedback_case_id",
            "cases",
            ["case_id"],
            ["case_id"],
            ondelete="CASCADE",
        )


def downgrade() -> None:
    with op.batch_alter_table("analyst_feedback") as batch_op:
        batch_op.drop_constraint("fk_analyst_feedback_case_id", type_="foreignkey")
    with op.batch_alter_table("case_audit_events") as batch_op:
        batch_op.drop_constraint("fk_case_audit_events_case_id", type_="foreignkey")

    op.drop_index("ix_feedback_tenant_case", table_name="analyst_feedback")
    op.drop_index("ix_audit_tenant_case", table_name="case_audit_events")
    op.drop_index("ix_cases_tenant_account", table_name="cases")
