import json
import os
import re
import shutil
import subprocess
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote, urlencode

GIB = 1024 ** 3


def is_user_expired(expires_at: str | None, now: datetime | None = None) -> bool:
    if not expires_at:
        return False
    ref = now or datetime.now(timezone.utc)
    raw = expires_at.strip()
    if not raw:
        return False
    try:
        if len(raw) == 10:
            expiry = datetime.strptime(raw, "%Y-%m-%d").replace(
                hour=23, minute=59, second=59, tzinfo=timezone.utc
            )
        else:
            expiry = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return False
    return ref > expiry


def is_user_over_limit(traffic_limit_gb: float | None, upload_bytes: int, download_bytes: int) -> bool:
    if traffic_limit_gb is None or traffic_limit_gb <= 0:
        return False
    return (max(0, upload_bytes) + max(0, download_bytes)) >= traffic_limit_gb * GIB


def is_user_eligible(user, now: datetime | None = None) -> bool:
    return (
        bool(user.enabled)
        and not is_user_expired(user.expires_at, now)
        and not is_user_over_limit(user.traffic_limit_gb, user.upload_bytes, user.download_bytes)
    )


def build_vless_link(user, srv) -> str:
    host = f"[{srv.server_address}]" if ":" in srv.server_address and not srv.server_address.startswith("[") else srv.server_address
    params = {
        "encryption": "none",
        "security": "reality",
        "sni": srv.sni,
        "fp": srv.fingerprint,
        "pbk": srv.public_key,
        "sid": srv.short_id,
        "type": srv.network_type,
    }
    if srv.flow and srv.network_type == "tcp":
        params["flow"] = srv.flow
        params["headerType"] = "none"
    return f"vless://{user.uuid}@{host}:{srv.port}?{urlencode(params)}#{quote(user.name)}"


def build_xray_config(users: list, srv, now: datetime | None = None) -> dict:
    clients = []
    for u in users:
        if not is_user_eligible(u, now):
            continue
        entry = {"id": u.uuid, "email": u.name}
        if srv.flow and srv.network_type == "tcp":
            entry["flow"] = srv.flow
        clients.append(entry)

    return {
        "log": {
            "loglevel": "warning",
            "access": "/var/log/xray/access.log",
            "error": "/var/log/xray/error.log",
        },
        "stats": {},
        "api": {"tag": "api", "services": ["StatsService", "HandlerService"]},
        "policy": {
            "levels": {"0": {"statsUserUplink": True, "statsUserDownlink": True, "statsUserOnline": True}},
            "system": {
                "statsInboundUplink": True,
                "statsInboundDownlink": True,
                "statsOutboundUplink": True,
                "statsOutboundDownlink": True,
            },
        },
        "inbounds": [
            {
                "tag": "api",
                "listen": "127.0.0.1",
                "port": srv.stats_api_port,
                "protocol": "dokodemo-door",
                "settings": {"address": "127.0.0.1"},
            },
            {
                "tag": "vless-reality",
                "listen": "0.0.0.0",
                "port": srv.port,
                "protocol": "vless",
                "settings": {"clients": clients, "decryption": "none"},
                "streamSettings": {
                    "network": srv.network_type,
                    "security": "reality",
                    "realitySettings": {
                        "show": False,
                        "dest": srv.dest,
                        "xver": 0,
                        "serverNames": [srv.sni],
                        "privateKey": srv.private_key,
                        "shortIds": [srv.short_id],
                    },
                },
                "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic"], "routeOnly": True},
            },
        ],
        "outbounds": [
            {"tag": "direct", "protocol": "freedom", "settings": {"domainStrategy": "UseIPv4"}},
            {"tag": "block", "protocol": "blackhole"},
        ],
        "routing": {
            "domainStrategy": "IPIfNonMatch",
            "rules": [
                {"type": "field", "inboundTag": ["api"], "outboundTag": "api"},
                {"type": "field", "protocol": ["bittorrent"], "outboundTag": "block"},
                {"type": "field", "ip": ["geoip:private"], "outboundTag": "block"},
            ],
        },
    }


def generate_x25519_keypair(xray_binary: str) -> tuple[str, str]:
    proc = subprocess.run([xray_binary, "x25519"], capture_output=True, text=True, check=True, timeout=5)
    priv = re.search(r"Private\s*key:\s*([A-Za-z0-9+/=_-]+)", proc.stdout, re.I)
    pub = re.search(r"(?:Public\s*key|Password):\s*([A-Za-z0-9+/=_-]+)", proc.stdout, re.I)
    if not priv or not pub:
        raise RuntimeError(f"Unable to parse xray x25519 output: {proc.stdout}")
    return priv.group(1), pub.group(1)


def validate_config_with_xray(xray_binary: str, config_dict: dict) -> tuple[bool, str]:
    serialized = json.dumps(config_dict, indent=2)
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as tmp:
        tmp.write(serialized)
        tmp_path = tmp.name
    try:
        proc = subprocess.run(
            [xray_binary, "run", "-test", "-config", tmp_path],
            capture_output=True,
            text=True,
            timeout=10,
        )
        return proc.returncode == 0, (proc.stdout + proc.stderr).strip()
    finally:
        if os.path.exists(tmp_path):
            os.unlink(tmp_path)


def apply_config_atomically(config_path: str, backup_dir: str, config_dict: dict) -> Path | None:
    target = Path(config_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    Path(backup_dir).mkdir(parents=True, exist_ok=True)

    backup_path = None
    if target.exists():
        ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        backup_path = Path(backup_dir) / f"config-{ts}.json"
        shutil.copy2(target, backup_path)

    tmp_target = target.with_suffix(".json.tmp")
    tmp_target.write_text(json.dumps(config_dict, indent=2), encoding="utf-8")
    os.replace(tmp_target, target)
    return backup_path


def query_user_stats(xray_binary: str, api_addr: str) -> dict[str, dict[str, int]]:
    """Query Xray StatsService via `xray api statsquery` and aggregate per-user bytes."""
    proc = subprocess.run(
        [xray_binary, "api", "statsquery", f"--server={api_addr}", "-pattern", "user>>>"],
        capture_output=True,
        text=True,
        timeout=8,
    )
    if proc.returncode != 0:
        return {}
    data = json.loads(proc.stdout or "{}")
    totals: dict[str, dict[str, int]] = {}
    for item in data.get("stat", []):
        name = item.get("name", "")
        val = int(item.get("value", 0))
        parts = name.split(">>>")
        if len(parts) == 4 and parts[0] == "user" and parts[2] == "traffic":
            email, direction = parts[1], parts[3]
            totals.setdefault(email, {"uplink": 0, "downlink": 0})
            if direction in ("uplink", "downlink"):
                totals[email][direction] += val
    return totals
