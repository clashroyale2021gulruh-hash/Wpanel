"""Initial baseline schema

Revision ID: 0001_initial_baseline
Revises:
Create Date: 2026-12-19
"""
from alembic import op
import sqlalchemy as sa

revision = "0001_initial_baseline"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "vpn_users",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("name", sa.String(length=64), nullable=False, unique=True),
        sa.Column("uuid", sa.String(length=36), nullable=False, unique=True),
        sa.Column("sub_token", sa.String(length=64), nullable=False, unique=True),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.text("1")),
        sa.Column("traffic_limit_gb", sa.Float(), nullable=True),
        sa.Column("upload_bytes", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("download_bytes", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("expires_at", sa.String(length=32), nullable=True),
        sa.Column("notes", sa.Text(), nullable=False, server_default=""),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_table(
        "server_settings",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("server_address", sa.String(length=255), nullable=False),
        sa.Column("port", sa.Integer(), nullable=False, server_default="443"),
        sa.Column("sni", sa.String(length=255), nullable=False),
        sa.Column("dest", sa.String(length=260), nullable=False),
        sa.Column("fingerprint", sa.String(length=32), nullable=False),
        sa.Column("flow", sa.String(length=64), nullable=False),
        sa.Column("network_type", sa.String(length=16), nullable=False),
        sa.Column("public_key", sa.String(length=128), nullable=False),
        sa.Column("private_key", sa.String(length=128), nullable=False),
        sa.Column("short_id", sa.String(length=32), nullable=False),
        sa.Column("stats_api_port", sa.Integer(), nullable=False, server_default="10085"),
    )
    op.create_table(
        "audit_logs",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("timestamp", sa.DateTime(timezone=True), nullable=False),
        sa.Column("actor", sa.String(length=64), nullable=False),
        sa.Column("action", sa.String(length=64), nullable=False),
        sa.Column("target", sa.String(length=128), nullable=False),
        sa.Column("detail", sa.Text(), nullable=False, server_default=""),
        sa.Column("ip", sa.String(length=64), nullable=False, server_default=""),
    )


def downgrade() -> None:
    op.drop_table("audit_logs")
    op.drop_table("server_settings")
    op.drop_table("vpn_users")
