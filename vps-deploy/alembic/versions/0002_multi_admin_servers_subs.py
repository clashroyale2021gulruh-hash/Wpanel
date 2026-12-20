"""Add multi-admin RBAC, servers, per-server traffic, subscriptions, and extended audit columns

Revision ID: 0002_multi_admin_servers_subs
Revises: 0001_initial_baseline
Create Date: 2026-12-19
"""
from alembic import op
import sqlalchemy as sa

revision = "0002_multi_admin_servers_subs"
down_revision = "0001_initial_baseline"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "admins",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("username", sa.String(length=64), nullable=False, unique=True),
        sa.Column("password_hash", sa.String(length=255), nullable=False),
        sa.Column("role", sa.String(length=16), nullable=False, server_default="admin"),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.text("1")),
        sa.Column("must_change_password", sa.Boolean(), nullable=False, server_default=sa.text("1")),
        sa.Column("can_manage_all_users", sa.Boolean(), nullable=False, server_default=sa.text("0")),
        sa.Column("max_users", sa.Integer(), nullable=True),
        sa.Column("max_total_traffic_gb", sa.Float(), nullable=True),
        sa.Column("allowed_server_ids_json", sa.Text(), nullable=False, server_default="[]"),
        sa.Column("allowed_protocols_json", sa.Text(), nullable=False, server_default='["vless-reality"]'),
        sa.Column("last_login_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )

    op.create_table(
        "servers",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("name", sa.String(length=64), nullable=False, unique=True),
        sa.Column("address", sa.String(length=255), nullable=False),
        sa.Column("country", sa.String(length=8), nullable=False, server_default="DE"),
        sa.Column("port", sa.Integer(), nullable=False, server_default="443"),
        sa.Column("endpoint_url", sa.String(length=255), nullable=False, server_default=""),
        sa.Column("credentials_encrypted", sa.Text(), nullable=False, server_default=""),
        sa.Column("sni", sa.String(length=255), nullable=False),
        sa.Column("dest", sa.String(length=260), nullable=False),
        sa.Column("fingerprint", sa.String(length=32), nullable=False, server_default="chrome"),
        sa.Column("flow", sa.String(length=64), nullable=False, server_default="xtls-rprx-vision"),
        sa.Column("network_type", sa.String(length=16), nullable=False, server_default="tcp"),
        sa.Column("public_key", sa.String(length=128), nullable=False, server_default=""),
        sa.Column("private_key_encrypted", sa.Text(), nullable=False, server_default=""),
        sa.Column("short_id", sa.String(length=32), nullable=False, server_default=""),
        sa.Column("max_users", sa.Integer(), nullable=True),
        sa.Column("max_monthly_traffic_gb", sa.Float(), nullable=True),
        sa.Column("monthly_used_bytes", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.text("1")),
        sa.Column("health_status", sa.String(length=24), nullable=False, server_default="unknown"),
        sa.Column("cpu_percent", sa.Float(), nullable=False, server_default="0"),
        sa.Column("ram_percent", sa.Float(), nullable=False, server_default="0"),
        sa.Column("xray_running", sa.Boolean(), nullable=False, server_default=sa.text("0")),
        sa.Column("config_valid", sa.Boolean(), nullable=False, server_default=sa.text("1")),
        sa.Column("last_checked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_synced_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )

    op.create_table(
        "user_server_access",
        sa.Column("user_id", sa.Integer(), sa.ForeignKey("vpn_users.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("server_id", sa.Integer(), sa.ForeignKey("servers.id", ondelete="CASCADE"), primary_key=True),
    )

    op.create_table(
        "user_server_traffic",
        sa.Column("user_id", sa.Integer(), sa.ForeignKey("vpn_users.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("server_id", sa.Integer(), sa.ForeignKey("servers.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("upload_bytes", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("download_bytes", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    )

    op.create_table(
        "subscriptions",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("user_id", sa.Integer(), sa.ForeignKey("vpn_users.id", ondelete="CASCADE"), nullable=False, unique=True),
        sa.Column("token_hash", sa.String(length=64), nullable=False),
        sa.Column("revoked", sa.Boolean(), nullable=False, server_default=sa.text("0")),
        sa.Column("last_fetched_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_user_agent", sa.String(length=255), nullable=True),
        sa.Column("fetch_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("rotated_at", sa.DateTime(timezone=True), nullable=True),
    )

    with op.batch_alter_table("vpn_users") as batch_op:
        batch_op.add_column(sa.Column("owner_admin_id", sa.Integer(), nullable=True))
        batch_op.add_column(sa.Column("protocol", sa.String(length=32), nullable=False, server_default="vless-reality"))

    with op.batch_alter_table("audit_logs") as batch_op:
        batch_op.add_column(sa.Column("actor_admin_id", sa.Integer(), nullable=True))
        batch_op.add_column(sa.Column("actor_role", sa.String(length=16), nullable=False, server_default="admin"))
        batch_op.add_column(sa.Column("object_type", sa.String(length=32), nullable=False, server_default="system"))
        batch_op.add_column(sa.Column("object_id", sa.String(length=64), nullable=False, server_default=""))


def downgrade() -> None:
    with op.batch_alter_table("audit_logs") as batch_op:
        batch_op.drop_column("object_id")
        batch_op.drop_column("object_type")
        batch_op.drop_column("actor_role")
        batch_op.drop_column("actor_admin_id")

    with op.batch_alter_table("vpn_users") as batch_op:
        batch_op.drop_column("protocol")
        batch_op.drop_column("owner_admin_id")

    op.drop_table("subscriptions")
    op.drop_table("user_server_traffic")
    op.drop_table("user_server_access")
    op.drop_table("servers")
    op.drop_table("admins")
