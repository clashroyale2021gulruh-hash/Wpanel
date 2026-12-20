import json
import os
import time
from pathlib import Path

from cryptography.fernet import Fernet

from app.reliability import (
    create_encrypted_backup,
    decrypt_and_validate_backup,
    redact_secrets,
    rotate_backups,
)


def test_backup_encryption_roundtrip_and_tamper_rejection(tmp_path: Path):
    key = Fernet.generate_key().decode()
    wrong_key = Fernet.generate_key().decode()
    db_file = tmp_path / "panel.db"
    db_file.write_text("sqlite-placeholder", encoding="utf-8")
    backup_dir = tmp_path / "archives"

    valid_cfg = json.dumps({"inbounds": [], "outbounds": []})
    archive, sha, size = create_encrypted_backup(
        db_path=db_file,
        server_configs={"srv-1": valid_cfg},
        backup_dir=backup_dir,
        encryption_key=key,
        trigger="manual",
    )
    assert archive.exists() and size > 0

    ok, errors, payload = decrypt_and_validate_backup(
        archive_path=archive,
        encryption_key=key,
        expected_sha256=sha,
    )
    assert ok is True
    assert errors == []
    assert "srv-1" in payload["configs"]

    bad_ok, bad_errors, _ = decrypt_and_validate_backup(
        archive_path=archive,
        encryption_key=wrong_key,
    )
    assert bad_ok is False
    assert any("decrypt" in e.lower() for e in bad_errors)

    tamper_ok, tamper_errors, _ = decrypt_and_validate_backup(
        archive_path=archive,
        encryption_key=key,
        expected_sha256="0" * 64,
    )
    assert tamper_ok is False
    assert any("checksum" in e.lower() for e in tamper_errors)


def test_backup_rotation_keeps_14(tmp_path: Path):
    backup_dir = tmp_path / "archives"
    backup_dir.mkdir()
    for i in range(18):
        p = backup_dir / f"xray-backup-2026-01-{i+1:02d}T00-00-00Z-scheduled.tar.enc"
        p.write_bytes(b"enc")
        ts = time.time() - (18 - i) * 60
        os.utime(p, (ts, ts))

    deleted = rotate_backups(backup_dir, keep=14)
    assert len(deleted) == 4
    remaining = list(backup_dir.glob("xray-backup-*.tar.enc"))
    assert len(remaining) == 14


def test_restore_validation_rejects_invalid_config(tmp_path: Path):
    key = Fernet.generate_key().decode()
    db_file = tmp_path / "panel.db"
    db_file.write_text("db", encoding="utf-8")
    backup_dir = tmp_path / "archives"

    archive, sha, _ = create_encrypted_backup(
        db_path=db_file,
        server_configs={"srv-bad": json.dumps({"broken": True})},
        backup_dir=backup_dir,
        encryption_key=key,
    )
    ok, errors, _ = decrypt_and_validate_backup(
        archive_path=archive,
        encryption_key=key,
        expected_sha256=sha,
    )
    assert ok is False
    assert len(errors) >= 1


def test_redact_secrets_strips_sensitive_tokens():
    sample = "privateKey=superSecretKey enc:bak:v1:abc:def:ghi"
    redacted = redact_secrets(sample)
    assert "superSecretKey" not in redacted
    assert "enc:bak:v1:" not in redacted
