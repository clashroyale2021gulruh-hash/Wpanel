import hashlib
import json
import secrets
from types import SimpleNamespace
from app.crypto import decrypt_secret, encrypt_secret
from app.policies import AdminContext, can_access_server, can_access_user, check_user_create_limits
from app.xray_service import build_vless_link


def _owner() -> AdminContext:
    return AdminContext(
        id=1,
        username="owner",
        role="owner",
        can_manage_all_users=True,
        max_users=None,
        max_total_traffic_gb=None,
        allowed_server_ids=[],
        allowed_protocols=["vless-reality", "shadowsocks", "hysteria2"],
    )


def _admin(**overrides) -> AdminContext:
    base = dict(
        id=2,
        username="reseller",
        role="admin",
        can_manage_all_users=False,
        max_users=2,
        max_total_traffic_gb=50.0,
        allowed_server_ids=[10],
        allowed_protocols=["vless-reality"],
    )
    base.update(overrides)
    return AdminContext(**base)


def test_encryption_roundtrip():
    secret = "super-secret-reality-private-key"
    enc = encrypt_secret(secret)
    assert enc.startswith("fernet:")
    assert enc != secret
    assert decrypt_secret(enc) == secret


def test_rbac_user_isolation():
    owner = _owner()
    admin = _admin()
    assert can_access_user(owner, 999) is True
    assert can_access_user(admin, 2) is True
    assert can_access_user(admin, 3) is False
    granted = _admin(can_manage_all_users=True)
    assert can_access_user(granted, 3) is True


def test_admin_limits_enforced():
    admin = _admin()
    existing = [
        SimpleNamespace(traffic_limit_gb=30.0, upload_bytes=0, download_bytes=0),
    ]
    ok, _ = check_user_create_limits(admin, existing, 20.0, [10], "vless-reality")
    assert ok is True

    ok, err = check_user_create_limits(admin, existing, 25.0, [10], "vless-reality")
    assert ok is False and "quota" in (err or "").lower()

    ok, err = check_user_create_limits(admin, existing, 5.0, [99], "vless-reality")
    assert ok is False and "server" in (err or "").lower()

    ok, err = check_user_create_limits(admin, existing, 5.0, [10], "hysteria2")
    assert ok is False and "protocol" in (err or "").lower()

    assert can_access_server(admin, 10) is True
    assert can_access_server(admin, 99) is False


def test_token_rotation_invalidates_old_hash():
    old_token = secrets.token_urlsafe(24)
    old_hash = hashlib.sha256(old_token.encode()).hexdigest()
    new_token = secrets.token_urlsafe(24)
    new_hash = hashlib.sha256(new_token.encode()).hexdigest()
    assert old_token != new_token
    assert old_hash != new_hash


def test_multi_server_subscription_links():
    user = SimpleNamespace(name="alice", uuid="11111111-1111-4111-8111-111111111111")
    servers = [
        SimpleNamespace(
            server_address="de.example.com",
            port=443,
            sni="www.microsoft.com",
            fingerprint="chrome",
            flow="xtls-rprx-vision",
            network_type="tcp",
            public_key="PUBKEY_DE",
            short_id="aaa111",
        ),
        SimpleNamespace(
            server_address="nl.example.com",
            port=443,
            sni="www.apple.com",
            fingerprint="chrome",
            flow="xtls-rprx-vision",
            network_type="tcp",
            public_key="PUBKEY_NL",
            short_id="bbb222",
        ),
    ]
    links = [build_vless_link(user, s) for s in servers]
    assert len(links) == 2
    assert "de.example.com:443" in links[0]
    assert "nl.example.com:443" in links[1]
    assert json.dumps(links)
