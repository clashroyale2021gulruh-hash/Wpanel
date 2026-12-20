from datetime import datetime, timezone
from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    String,
    Table,
    Text,
    create_engine,
)
from sqlalchemy.orm import declarative_base, relationship, sessionmaker
from app.config import settings

connect_args = {"check_same_thread": False} if settings.database_url.startswith("sqlite") else {}
engine = create_engine(settings.database_url, connect_args=connect_args, future=True)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine, future=True)
Base = declarative_base()


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


user_server_access = Table(
    "user_server_access",
    Base.metadata,
    Column("user_id", Integer, ForeignKey("vpn_users.id", ondelete="CASCADE"), primary_key=True),
    Column("server_id", Integer, ForeignKey("servers.id", ondelete="CASCADE"), primary_key=True),
)


class Admin(Base):
    __tablename__ = "admins"

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String(64), unique=True, nullable=False, index=True)
    password_hash = Column(String(255), nullable=False)
    role = Column(String(16), default="admin", nullable=False)  # owner | admin
    enabled = Column(Boolean, default=True, nullable=False)
    must_change_password = Column(Boolean, default=True, nullable=False)
    can_manage_all_users = Column(Boolean, default=False, nullable=False)
    max_users = Column(Integer, nullable=True)
    max_total_traffic_gb = Column(Float, nullable=True)
    allowed_server_ids_json = Column(Text, default="[]", nullable=False)
    allowed_protocols_json = Column(Text, default='["vless-reality"]', nullable=False)
    last_login_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)


class Server(Base):
    __tablename__ = "servers"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(64), unique=True, nullable=False)
    address = Column(String(255), nullable=False)
    country = Column(String(8), default="DE", nullable=False)
    port = Column(Integer, default=443, nullable=False)
    endpoint_url = Column(String(255), default="", nullable=False)
    credentials_encrypted = Column(Text, default="", nullable=False)
    sni = Column(String(255), default="www.microsoft.com", nullable=False)
    dest = Column(String(260), default="www.microsoft.com:443", nullable=False)
    fingerprint = Column(String(32), default="chrome", nullable=False)
    flow = Column(String(64), default="xtls-rprx-vision", nullable=False)
    network_type = Column(String(16), default="tcp", nullable=False)
    public_key = Column(String(128), default="", nullable=False)
    private_key_encrypted = Column(Text, default="", nullable=False)
    short_id = Column(String(32), default="", nullable=False)
    max_users = Column(Integer, nullable=True)
    max_monthly_traffic_gb = Column(Float, nullable=True)
    monthly_used_bytes = Column(Integer, default=0, nullable=False)
    enabled = Column(Boolean, default=True, nullable=False)
    health_status = Column(String(24), default="unknown", nullable=False)
    cpu_percent = Column(Float, default=0.0, nullable=False)
    ram_percent = Column(Float, default=0.0, nullable=False)
    disk_percent = Column(Float, default=0.0, nullable=False)
    tls_cert_expires_at = Column(DateTime(timezone=True), nullable=True)
    reality_key_expires_at = Column(DateTime(timezone=True), nullable=True)
    xray_running = Column(Boolean, default=False, nullable=False)
    config_valid = Column(Boolean, default=True, nullable=False)
    last_checked_at = Column(DateTime(timezone=True), nullable=True)
    last_synced_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)


class VpnUser(Base):
    __tablename__ = "vpn_users"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(64), unique=True, nullable=False, index=True)
    uuid = Column(String(36), unique=True, nullable=False)
    sub_token = Column(String(64), unique=True, nullable=False, index=True)
    enabled = Column(Boolean, default=True, nullable=False)
    traffic_limit_gb = Column(Float, nullable=True)
    upload_bytes = Column(Integer, default=0, nullable=False)
    download_bytes = Column(Integer, default=0, nullable=False)
    expires_at = Column(String(32), nullable=True)  # YYYY-MM-DD
    notes = Column(Text, default="", nullable=False)
    owner_admin_id = Column(Integer, ForeignKey("admins.id", ondelete="SET NULL"), nullable=True)
    protocol = Column(String(32), default="vless-reality", nullable=False)
    last_seen_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    servers = relationship("Server", secondary=user_server_access, lazy="selectin")
    subscription = relationship("Subscription", uselist=False, back_populates="user", cascade="all, delete-orphan")


class UserServerTraffic(Base):
    __tablename__ = "user_server_traffic"

    user_id = Column(Integer, ForeignKey("vpn_users.id", ondelete="CASCADE"), primary_key=True)
    server_id = Column(Integer, ForeignKey("servers.id", ondelete="CASCADE"), primary_key=True)
    upload_bytes = Column(Integer, default=0, nullable=False)
    download_bytes = Column(Integer, default=0, nullable=False)
    updated_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)


class Subscription(Base):
    __tablename__ = "subscriptions"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("vpn_users.id", ondelete="CASCADE"), unique=True, nullable=False)
    token_hash = Column(String(64), nullable=False)
    revoked = Column(Boolean, default=False, nullable=False)
    last_fetched_at = Column(DateTime(timezone=True), nullable=True)
    last_user_agent = Column(String(255), nullable=True)
    fetch_count = Column(Integer, default=0, nullable=False)
    rotated_at = Column(DateTime(timezone=True), nullable=True)

    user = relationship("VpnUser", back_populates="subscription")


class ServerSetting(Base):
    __tablename__ = "server_settings"

    id = Column(Integer, primary_key=True, default=1)
    server_address = Column(String(255), default="vpn.example.com", nullable=False)
    port = Column(Integer, default=443, nullable=False)
    sni = Column(String(255), default="www.microsoft.com", nullable=False)
    dest = Column(String(260), default="www.microsoft.com:443", nullable=False)
    fingerprint = Column(String(32), default="chrome", nullable=False)
    flow = Column(String(64), default="xtls-rprx-vision", nullable=False)
    network_type = Column(String(16), default="tcp", nullable=False)
    public_key = Column(String(128), default="", nullable=False)
    private_key = Column(String(128), default="", nullable=False)
    short_id = Column(String(32), default="", nullable=False)
    stats_api_port = Column(Integer, default=10085, nullable=False)


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id = Column(Integer, primary_key=True, index=True)
    timestamp = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    actor = Column(String(64), nullable=False)
    actor_admin_id = Column(Integer, nullable=True)
    actor_role = Column(String(16), default="admin", nullable=False)
    action = Column(String(64), nullable=False)
    object_type = Column(String(32), default="system", nullable=False)
    object_id = Column(String(64), default="", nullable=False)
    target = Column(String(128), nullable=False)
    detail = Column(Text, default="", nullable=False)
    ip = Column(String(64), default="", nullable=False)


class BackupRecord(Base):
    __tablename__ = "backup_records"

    id = Column(Integer, primary_key=True, index=True)
    file_name = Column(String(255), unique=True, nullable=False)
    trigger = Column(String(24), default="scheduled", nullable=False)  # scheduled | manual | pre_restore
    size_bytes = Column(Integer, default=0, nullable=False)
    sha256 = Column(String(64), nullable=False)
    encrypted = Column(Boolean, default=True, nullable=False)
    server_config_count = Column(Integer, default=0, nullable=False)
    remote_target = Column(String(16), default="none", nullable=False)
    remote_status = Column(String(24), default="local_only", nullable=False)
    remote_error = Column(Text, nullable=True)
    status = Column(String(16), default="ok", nullable=False)
    error_message = Column(Text, nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)


def init_db() -> None:
    Base.metadata.create_all(bind=engine)

