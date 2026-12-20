import base64
import secrets
import shutil
import uuid as uuidlib
from contextlib import asynccontextmanager
from pathlib import Path
import psutil
from apscheduler.schedulers.background import BackgroundScheduler
from fastapi import Depends, FastAPI, HTTPException, Request, Response
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.config import settings
from app.models import AuditLog, ServerSetting, SessionLocal, VpnUser, init_db
from app.security import (
    check_rate_limit,
    clear_failed_logins,
    create_session_token,
    hash_password,
    read_session_token,
    record_failed_login,
    verify_password,
)
from app.xray_service import (
    apply_config_atomically,
    build_vless_link,
    build_xray_config,
    generate_x25519_keypair,
    is_user_eligible,
    is_user_expired,
    is_user_over_limit,
    query_user_stats,
    validate_config_with_xray,
)

COOKIE_NAME = "xray_panel_session"
_admin_password_hash = hash_password(settings.admin_password) if settings.admin_password else ""


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def require_admin(request: Request) -> str:
    token = request.cookies.get(COOKIE_NAME)
    user = read_session_token(token or "")
    if not user:
        raise HTTPException(status_code=401, detail="Authentication required")
    return user


def log_audit(db: Session, actor: str, action: str, target: str, detail: str, ip: str) -> None:
    db.add(AuditLog(actor=actor, action=action, target=target, detail=detail, ip=ip))
    db.commit()


def sync_stats_and_enforce() -> None:
    db = SessionLocal()
    try:
        stats = query_user_stats(settings.xray_binary, settings.xray_api_addr)
        users = db.query(VpnUser).all()
        changed = False
        for u in users:
            if u.name in stats:
                u.upload_bytes += stats[u.name]["uplink"]
                u.download_bytes += stats[u.name]["downlink"]
                changed = True
            if u.enabled and (
                is_user_expired(u.expires_at)
                or is_user_over_limit(u.traffic_limit_gb, u.upload_bytes, u.download_bytes)
            ):
                u.enabled = False
                db.add(
                    AuditLog(
                        actor="scheduler",
                        action="user.auto_disabled",
                        target=u.name,
                        detail="Disabled due to expiry or traffic limit",
                        ip="127.0.0.1",
                    )
                )
                changed = True
        if changed:
            db.commit()
    except Exception:
        db.rollback()
    finally:
        db.close()


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    db = SessionLocal()
    try:
        if not db.query(ServerSetting).first():
            db.add(ServerSetting(id=1, short_id=secrets.token_hex(8)))
            db.commit()
    finally:
        db.close()

    scheduler = BackgroundScheduler()
    scheduler.add_job(sync_stats_and_enforce, "interval", seconds=settings.stats_interval_seconds)
    scheduler.start()
    yield
    scheduler.shutdown(wait=False)


app = FastAPI(title="Xray Reality Control Panel", lifespan=lifespan)


class LoginBody(BaseModel):
    password: str = Field(min_length=1, max_length=128)


class UserCreate(BaseModel):
    name: str = Field(min_length=2, max_length=48, pattern=r"^[a-zA-Z0-9._-]+$")
    traffic_limit_gb: float | None = Field(default=None, gt=0)
    expires_at: str | None = None
    notes: str = Field(default="", max_length=400)


@app.post("/api/auth/login")
def login(body: LoginBody, request: Request, response: Response, db: Session = Depends(get_db)):
    ip = request.client.host if request.client else "unknown"
    allowed, retry = check_rate_limit(ip)
    if not allowed:
        raise HTTPException(status_code=429, detail=f"Too many failed attempts. Retry in {retry}s.")
    if not _admin_password_hash or not verify_password(body.password, _admin_password_hash):
        record_failed_login(ip)
        log_audit(db, "anonymous", "auth.login_failed", "admin", "Invalid password", ip)
        raise HTTPException(status_code=401, detail="Incorrect password")
    clear_failed_logins(ip)
    token = create_session_token(settings.admin_username)
    response.set_cookie(
        key=COOKIE_NAME,
        value=token,
        httponly=True,
        secure=settings.session_cookie_secure,
        samesite="lax",
        max_age=60 * 60 * 24 * 7,
    )
    log_audit(db, settings.admin_username, "auth.login", "admin", "Login succeeded", ip)
    return {"authenticated": True}


@app.post("/api/auth/logout")
def logout(response: Response):
    response.delete_cookie(COOKIE_NAME)
    return {"ok": True}


@app.get("/api/dashboard")
def dashboard(_admin: str = Depends(require_admin), db: Session = Depends(get_db)):
    users = db.query(VpnUser).all()
    vm = psutil.virtual_memory()
    net = psutil.net_io_counters()
    return {
        "cpu_percent": psutil.cpu_percent(interval=0.1),
        "ram_percent": vm.percent,
        "ram_used_bytes": vm.used,
        "ram_total_bytes": vm.total,
        "net_bytes_sent": net.bytes_sent,
        "net_bytes_recv": net.bytes_recv,
        "users_total": len(users),
        "users_active": sum(1 for u in users if is_user_eligible(u)),
    }


@app.get("/api/users")
def list_users(_admin: str = Depends(require_admin), db: Session = Depends(get_db)):
    users = db.query(VpnUser).order_by(VpnUser.created_at.desc()).all()
    return {"users": [
        {
            "id": u.id,
            "name": u.name,
            "uuid": u.uuid,
            "enabled": u.enabled,
            "traffic_limit_gb": u.traffic_limit_gb,
            "upload_bytes": u.upload_bytes,
            "download_bytes": u.download_bytes,
            "expires_at": u.expires_at,
            "notes": u.notes,
            "eligible": is_user_eligible(u),
        }
        for u in users
    ]}


@app.post("/api/users", status_code=201)
def create_user(
    body: UserCreate,
    request: Request,
    admin: str = Depends(require_admin),
    db: Session = Depends(get_db),
):
    if db.query(VpnUser).filter(VpnUser.name == body.name).first():
        raise HTTPException(status_code=409, detail="User already exists")
    u = VpnUser(
        name=body.name,
        uuid=str(uuidlib.uuid4()),
        sub_token=secrets.token_urlsafe(24),
        enabled=True,
        traffic_limit_gb=body.traffic_limit_gb,
        expires_at=body.expires_at,
        notes=body.notes,
    )
    db.add(u)
    db.commit()
    db.refresh(u)
    log_audit(db, admin, "user.created", u.name, f"UUID {u.uuid}", request.client.host if request.client else "")
    return {"id": u.id, "name": u.name, "uuid": u.uuid}


@app.get("/api/users/{user_id}/config")
def user_config(user_id: int, _admin: str = Depends(require_admin), db: Session = Depends(get_db)):
    u = db.get(VpnUser, user_id)
    if not u:
        raise HTTPException(status_code=404, detail="User not found")
    srv = db.query(ServerSetting).first()
    link = build_vless_link(u, srv)
    return {
        "vless_link": link,
        "subscription_url": f"{settings.panel_public_url.rstrip('/')}/api/sub/{u.sub_token}",
    }


@app.get("/api/sub/{token}")
def subscription(token: str, db: Session = Depends(get_db)):
    u = db.query(VpnUser).filter(VpnUser.sub_token == token).first()
    if not u or not is_user_eligible(u):
        raise HTTPException(status_code=404, detail="Inactive or unknown subscription")
    srv = db.query(ServerSetting).first()
    link = build_vless_link(u, srv)
    encoded = base64.b64encode((link + "\n").encode("utf-8")).decode("ascii")
    return Response(content=encoded, media_type="text/plain")


@app.post("/api/settings/generate-keys")
def generate_keys(request: Request, admin: str = Depends(require_admin), db: Session = Depends(get_db)):
    priv, pub = generate_x25519_keypair(settings.xray_binary)
    sid = secrets.token_hex(8)
    srv = db.query(ServerSetting).first()
    srv.private_key, srv.public_key, srv.short_id = priv, pub, sid
    db.commit()
    log_audit(db, admin, "settings.keypair_rotated", "reality", f"shortId={sid}", request.client.host if request.client else "")
    return {"public_key": pub, "short_id": sid}


@app.post("/api/xray/apply")
def apply_config(request: Request, admin: str = Depends(require_admin), db: Session = Depends(get_db)):
    users = db.query(VpnUser).all()
    srv = db.query(ServerSetting).first()
    cfg = build_xray_config(users, srv)
    ok, output = validate_config_with_xray(settings.xray_binary, cfg)
    if not ok:
        raise HTTPException(status_code=400, detail=f"xray run -test failed: {output}")
    backup = apply_config_atomically(settings.xray_config_path, settings.xray_backup_dir, cfg)
    try:
        # Optional: signal reload via SIGHUP or docker API in production deployment
        log_audit(db, admin, "xray.applied", "config.json", output[:180], request.client.host if request.client else "")
    except Exception as exc:
        if backup and backup.exists():
            shutil.copy2(backup, settings.xray_config_path)
        raise HTTPException(status_code=500, detail=f"Reload failed, rolled back: {exc}")
    return {"ok": True, "validation": output, "backup": str(backup) if backup else None}


@app.get("/api/xray/logs")
def get_logs(lines: int = 200, _admin: str = Depends(require_admin)):
    p = Path(settings.xray_log_path)
    if not p.exists():
        return {"lines": []}
    clamped = max(10, min(1000, lines))
    content = p.read_text(encoding="utf-8", errors="replace").splitlines()
    return {"lines": content[-clamped:]}
