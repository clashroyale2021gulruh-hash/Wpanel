import base64
import hashlib
import logging
import os
from cryptography.fernet import Fernet, InvalidToken

logger = logging.getLogger(__name__)
_ephemeral_key: bytes | None = None


def _get_fernet() -> Fernet:
    global _ephemeral_key
    raw = os.getenv("ENCRYPTION_KEY", "").strip()
    if raw:
        try:
            return Fernet(raw.encode("utf-8"))
        except ValueError:
            # Derive valid Fernet key deterministically from arbitrary passphrase env var
            digest = hashlib.sha256(raw.encode("utf-8")).digest()
            return Fernet(base64.urlsafe_b64encode(digest))

    if _ephemeral_key is None:
        _ephemeral_key = Fernet.generate_key()
        logger.warning(
            "ENCRYPTION_KEY is not set; using an ephemeral in-memory key. "
            "Set ENCRYPTION_KEY in .env before storing production secrets."
        )
    return Fernet(_ephemeral_key)


def encrypt_secret(plaintext: str) -> str:
    if not plaintext:
        return ""
    if plaintext.startswith("fernet:"):
        return plaintext
    token = _get_fernet().encrypt(plaintext.encode("utf-8")).decode("utf-8")
    return f"fernet:{token}"


def decrypt_secret(stored: str | None) -> str:
    if not stored:
        return ""
    if not stored.startswith("fernet:"):
        return stored
    try:
        token = stored[len("fernet:") :].encode("utf-8")
        return _get_fernet().decrypt(token).decode("utf-8")
    except InvalidToken:
        return ""
