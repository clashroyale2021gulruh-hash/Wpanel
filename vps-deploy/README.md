# Xray Reality Control — Python 3.12 + FastAPI VPS Deployment

Self-hosted web management panel for **Xray VPN servers (VLESS + XTLS Reality)** with multi-admin RBAC, per-admin limits, multi-server registry, encrypted secrets at rest, unified multi-format subscriptions, bulk user operations, and Alembic migrations.

## What Is Done
- **Roles & Multi-Admin RBAC**: `owner` and `admin` roles, Argon2 password hashing, login rate limiting, session expiry, forced password change on first login, one-time generated admin password support, and `can_manage_all_users` override.
- **Per-Admin Limits**: Max user count, max total traffic (GB) across owned users, allowed servers (multi-select), and allowed protocol tags (`vless-reality`, `shadowsocks`, `hysteria2`).
- **Multi-Server Registry**: Multiple Xray nodes with country, address, encrypted credentials & Reality private keys (Fernet / AES-256-GCM using `ENCRYPTION_KEY`), health checks (reachability, Xray running, config valid, CPU/RAM), per-server max users & monthly traffic limits.
- **Unified Subscriptions**: One URL per user (`/api/sub/{token}?format=vless|clash|singbox`) returning Base64 `vless://` list, Clash YAML, or sing-box JSON dynamically across all allowed servers; token rotation, revocation, and fetch telemetry (`last_fetched_at`, `last_user_agent`, `fetch_count`).
- **Enhanced User Management**: Owning admin, allowed servers, cascade deletion across all servers + subscription revocation + audit preservation, bulk actions (`disable`, `enable`, `extend_expiry`, `reset_traffic`).
- **Background Jobs**: Per-server config validation (`xray run -test`), timestamped backups, automatic rollback on failure, and periodic per-user/per-server traffic & expiry enforcement.
- **Encrypted Backups & Restore**: Daily encrypted backups (`BACKUP_ENCRYPTION_KEY`, falling back to `ENCRYPTION_KEY`; Fernet in Python, AES-256-GCM in Node), automatic retention of the last **14** backups, optional remote upload (**S3-compatible** or **SFTP** via `.env`), Owner-only download and restore with confirmation (`xray run -test` / schema validation before applying + pre-restore safety snapshot).
- **Secret Redaction**: Audit entries and logs scrub private keys, passwords, tokens, and encrypted envelopes automatically.
- **Alembic Migrations**: `0001_initial_baseline.py`, `0002_multi_admin_servers_subs.py`, and additive `0003_backups_and_alerts.py` (backups schema) using SQLite batch mode.
- **Tests**: `pytest` coverage for config generation, links, expiry/limit checks, Fernet encryption, RBAC isolation, admin limits, token rotation, multi-server subscriptions, backup round-trip/rotation (14), invalid restore rejection, and secret redaction.

## What Is Not Included
- Full FastAPI route wiring for `/api/backups` inside `app/main.py` (the live Node/Express panel implements the complete interactive API & UI; the Python VPS bundle provides `app/reliability.py`, `models.py`, Alembic `0003`, `.env.example`, and `tests/test_reliability.py`).
- Live remote S3/SFTP uploads inside the AI Studio preview unless credentials are configured in `.env`.
- Live remote SSH/gRPC push orchestration across external VPS nodes inside the cloud preview (runs in safe simulation mode until deployed with live remote credentials on a VPS).
- Automatic Let's Encrypt certificate provisioning inside the panel container (use Caddy/Nginx via `Caddyfile.example`).
- WebSocket real-time log streaming and passkey/SSO authentication.


## Local Run (Development)
```bash
python3.12 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env

# Generate required secrets and place them in .env:
#   openssl rand -hex 32
#   python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"

# Run Alembic migrations
alembic upgrade head

# Start FastAPI panel
uvicorn app.main:app --reload --port 8000
```

## Run Unit Tests
```bash
pytest -v
```

## Ubuntu 24.04 VPS Deployment (Docker Compose)
```bash
# 1. Install Docker & Compose plugin
curl -fsSL https://get.docker.com | sh
sudo usermod -aG docker $USER

# 2. Configure environment (never commit .env!)
cp .env.example .env
nano .env

# 3. Build, migrate, and start Xray + Panel containers
docker compose up -d --build
docker compose exec panel alembic upgrade head

# 4. Run behind HTTPS with Caddy or Nginx (do NOT expose port 8000 directly)
# See Caddyfile.example for a minimal TLS reverse proxy configuration.
```

## Security Notes
- Keep `ENCRYPTION_KEY`, `SESSION_SECRET`, and `ADMIN_PASSWORD` strictly in `.env` (never in Git).
- Back up your `.env` `ENCRYPTION_KEY` alongside your SQLite DB — losing it makes encrypted server credentials and Reality private keys unreadable.
- Always terminate TLS in Caddy or Nginx with `SESSION_COOKIE_SECURE=true`.
