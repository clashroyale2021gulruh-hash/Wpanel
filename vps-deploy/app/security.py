import time
import secrets
from collections import defaultdict
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer
from app.config import settings

ph = PasswordHasher()
_fallback_secret = secrets.token_hex(32)
_login_attempts: dict[str, list[float]] = defaultdict(list)

RATE_LIMIT_WINDOW = 900  # 15 minutes
RATE_LIMIT_MAX = 5
SESSION_MAX_AGE = 60 * 60 * 24 * 7  # 7 days


def _get_serializer() -> URLSafeTimedSerializer:
    secret = settings.session_secret or _fallback_secret
    return URLSafeTimedSerializer(secret, salt="xray-panel-session")


def hash_password(password: str) -> str:
    return ph.hash(password)


def verify_password(plain: str, hashed: str) -> bool:
    try:
        return ph.verify(hashed, plain)
    except VerifyMismatchError:
        return False


def create_session_token(username: str) -> str:
    return _get_serializer().dumps({"u": username})


def read_session_token(token: str) -> str | None:
    try:
        data = _get_serializer().loads(token, max_age=SESSION_MAX_AGE)
        return data.get("u")
    except (BadSignature, SignatureExpired):
        return None


def check_rate_limit(ip: str) -> tuple[bool, int]:
    now = time.time()
    recent = [t for t in _login_attempts[ip] if now - t < RATE_LIMIT_WINDOW]
    _login_attempts[ip] = recent
    if len(recent) >= RATE_LIMIT_MAX:
        retry_after = max(1, int(RATE_LIMIT_WINDOW - (now - recent[0])))
        return False, retry_after
    return True, 0


def record_failed_login(ip: str) -> None:
    _login_attempts[ip].append(time.time())


def clear_failed_logins(ip: str) -> None:
    _login_attempts.pop(ip, None)
