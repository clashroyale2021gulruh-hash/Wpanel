"""Additive migration for encrypted backups."""
from alembic import op
import sqlalchemy as sa

revision = "0003_backups_and_alerts"
down_revision = "0002_multi_admin_servers_subs"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("servers") as batch_op:
        batch_op.add_column(sa.Column("disk_percent", sa.Float(), nullable=False, server_default="0"))
        batch_op.add_column(sa.Column("tls_cert_expires_at", sa.DateTime(timezone=True), nullable=True))
        batch_op.add_column(sa.Column("reality_key_expires_at", sa.DateTime(timezone=True), nullable=True))

    op.create_table(
        "backup_records",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("file_name", sa.String(length=255), nullable=False, unique=True),
        sa.Column("trigger", sa.String(length=24), nullable=False, server_default="scheduled"),
        sa.Column("size_bytes", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("sha256", sa.String(length=64), nullable=False),
        sa.Column("encrypted", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("server_config_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("remote_target", sa.String(length=16), nullable=False, server_default="none"),
        sa.Column("remote_status", sa.String(length=24), nullable=False, server_default="local_only"),
        sa.Column("remote_error", sa.Text(), nullable=True),
        sa.Column("status", sa.String(length=16), nullable=False, server_default="ok"),
        sa.Column("error_message", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )


def downgrade() -> None:
    op.drop_table("backup_records")
    with op.batch_alter_table("servers") as batch_op:
        batch_op.drop_column("reality_key_expires_at")
        batch_op.drop_column("tls_cert_expires_at")
        batch_op.drop_column("disk_percent")
