"""Backup and secret-redaction utilities for the Python FastAPI VPS panel."""
from __future__ import annotations

import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import tarfile
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from cryptography.fernet import Fernet, InvalidToken

SECRET_PATTERNS = [
    re.compile(r"(privateKey|password|secret|token|authorization)\s*[:=]\s*[\"']?[^\s\"',}]+", re.I),
    re.compile(r"enc:(?:bak:)?v1:[A-Za-z0-9+/=:_.-]+"),
]


def redact_secrets(text: str) -> str:
    """Scrub private keys, passwords, tokens, and encrypted envelopes from logs."""
    if not text:
        return ""
    out = str(text)
    out = SECRET_PATTERNS[0].sub(lambda m: f"{m.group(1)}=[REDACTED]", out)
    out = SECRET_PATTERNS[1].sub("[REDACTED_ENC]", out)
    return out


def _get_fernet(key: Optional[str] = None) -> Fernet:
    raw = (key or os.getenv("BACKUP_ENCRYPTION_KEY") or os.getenv("ENCRYPTION_KEY") or "").strip()
    if not raw:
        raise ValueError("BACKUP_ENCRYPTION_KEY or ENCRYPTION_KEY must be set in .env")
    return Fernet(raw.encode("utf-8"))


def create_encrypted_backup(
    *,
    db_path: Path,
    server_configs: Dict[str, str],
    backup_dir: Path,
    encryption_key: Optional[str] = None,
    trigger: str = "scheduled",
) -> Tuple[Path, str, int]:
    """Bundle DB snapshot and all server Xray configs into a Fernet-encrypted .tar.enc archive."""
    backup_dir.mkdir(parents=True, exist_ok=True)
    fernet = _get_fernet(encryption_key)
    now = datetime.now(timezone.utc)
    stamp = now.strftime("%Y-%m-%dT%H-%M-%SZ")
    file_name = f"xray-backup-{stamp}-{trigger}.tar.enc"
    target = backup_dir / file_name

    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        manifest = json.dumps(
            {
                "version": 1,
                "created_at": now.isoformat(),
                "trigger": trigger,
                "server_ids": list(server_configs.keys()),
            }
        ).encode("utf-8")
        m_info = tarfile.TarInfo("manifest.json")
        m_info.size = len(manifest)
        tar.addfile(m_info, io.BytesIO(manifest))

        if db_path.exists():
            tar.add(str(db_path), arcname="panel.db")

        for sid, cfg_json in server_configs.items():
            safe_sid = re.sub(r"[^a-zA-Z0-9._-]", "_", sid)
            data = cfg_json.encode("utf-8")
            c_info = tarfile.TarInfo(f"configs/{safe_sid}.json")
            c_info.size = len(data)
            tar.addfile(c_info, io.BytesIO(data))

    encrypted = fernet.encrypt(buf.getvalue())
    sha256 = hashlib.sha256(encrypted).hexdigest()
    tmp_path = backup_dir / f".{file_name}.tmp"
    tmp_path.write_bytes(encrypted)
    os.chmod(tmp_path, 0o600)
    tmp_path.replace(target)
    return target, sha256, len(encrypted)


def rotate_backups(backup_dir: Path, keep: int = 14) -> List[Path]:
    """Keep only the newest `keep` *.tar.enc archives and delete older ones."""
    keep_n = max(1, int(keep))
    files = sorted(backup_dir.glob("xray-backup-*.tar.enc"), key=lambda p: p.stat().st_mtime, reverse=True)
    deleted: List[Path] = []
    for old in files[keep_n:]:
        try:
            old.unlink()
            deleted.append(old)
        except OSError:
            pass
    return deleted


def decrypt_and_validate_backup(
    *,
    archive_path: Path,
    encryption_key: Optional[str] = None,
    expected_sha256: Optional[str] = None,
    xray_binary: str = "/usr/local/bin/xray",
    config_validator: Optional[Callable[[Dict[str, Any]], Tuple[bool, str]]] = None,
) -> Tuple[bool, List[str], Dict[str, Any]]:
    """Decrypt archive, verify SHA-256 and validate every embedded Xray config before restore."""
    errors: List[str] = []
    raw = archive_path.read_bytes()
    if expected_sha256 and hashlib.sha256(raw).hexdigest() != expected_sha256:
        return False, ["Backup checksum mismatch"], {}

    try:
        fernet = _get_fernet(encryption_key)
        decrypted = fernet.decrypt(raw)
    except (InvalidToken, ValueError):
        return False, ["Failed to decrypt backup archive (check BACKUP_ENCRYPTION_KEY / ENCRYPTION_KEY)"], {}

    configs: Dict[str, str] = {}
    manifest: Dict[str, Any] = {}
    has_db = False

    with tarfile.open(fileobj=io.BytesIO(decrypted), mode="r:gz") as tar:
        for member in tar.getmembers():
            if member.name.startswith("/") or ".." in Path(member.name).parts:
                errors.append(f"Unsafe path in backup archive: {member.name}")
                continue
            extracted = tar.extractfile(member)
            if not extracted:
                continue
            data = extracted.read()
            if member.name == "manifest.json":
                manifest = json.loads(data.decode("utf-8"))
            elif member.name == "panel.db":
                has_db = True
            elif member.name.startswith("configs/") and member.name.endswith(".json"):
                sid = Path(member.name).stem
                configs[sid] = data.decode("utf-8")

    if not manifest:
        errors.append("Backup archive missing manifest.json")
    if not has_db:
        errors.append("Backup archive missing panel.db")

    has_xray = shutil.which(xray_binary) is not None or Path(xray_binary).exists()
    for sid, cfg_json in configs.items():
        try:
            parsed = json.loads(cfg_json)
        except json.JSONDecodeError:
            errors.append(f"Config for {sid} is not valid JSON")
            continue

        if config_validator is not None:
            ok, msg = config_validator(parsed)
            if not ok:
                errors.append(f"Config for {sid} invalid: {msg}")
        elif has_xray:
            with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as tf:
                tf.write(cfg_json)
                tmp_cfg = Path(tf.name)
            try:
                proc = subprocess.run(
                    [xray_binary, "run", "-test", "-config", str(tmp_cfg)],
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                if proc.returncode != 0:
                    errors.append(f"xray run -test failed for {sid}: {redact_secrets(proc.stderr or proc.stdout)[:160]}")
            finally:
                tmp_cfg.unlink(missing_ok=True)
        else:
            if not isinstance(parsed.get("inbounds"), list) or not isinstance(parsed.get("outbounds"), list):
                errors.append(f"Config for {sid} missing inbounds/outbounds")

    return len(errors) == 0, errors, {"manifest": manifest, "configs": configs}
