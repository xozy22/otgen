"""external events: FortiGuard signature ID of IPS events (link to the vulnerability description)

Revision ID: 0002
Revises: 0001
Create Date: 2026-12-07 22:00:00
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0002"
down_revision = "0001"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # databases created by create_all from newer models already have the column
    columns = {c["name"] for c in sa.inspect(op.get_bind()).get_columns("external_events")}
    if "attack_id" in columns:
        return
    with op.batch_alter_table("external_events", schema=None) as batch_op:
        batch_op.add_column(sa.Column("attack_id", sa.Integer(), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table("external_events", schema=None) as batch_op:
        batch_op.drop_column("attack_id")
