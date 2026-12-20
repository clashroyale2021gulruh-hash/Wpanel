from datetime import datetime, timezone
from types import SimpleNamespace
from app.xray_service import (
    build_vless_link,
    build_xray_config,
    is_user_eligible,
    is_user_expired,
    is_user_over_limit,
)


def _srv():
    return SimpleNamespace(
        server_address="vpn.example.com",
        port=443,
        sni="www.microsoft.com",
        dest="www.microsoft.com:443",
        fingerprint="chrome",
        flow="xtls-rprx-vision",
        network_type="tcp",
        public_key="PUBKEY_EXAMPLE_32_BYTES_BASE64URL",
        private_key="PRIVKEY_EXAMPLE_32_BYTES_BASE64URL",
        short_id="0123456789abcdef",
        stats_api_port=10085,
    )


def test_expiry_logic():
    now = datetime(2026, 12, 19, 12, 0, tzinfo=timezone.utc)
    assert is_user_expired(None, now) is False
    assert is_user_expired("2026-12-18", now) is True
    assert is_user_expired("2026-12-20", now) is False


def test_traffic_limit_logic():
    ten_gb = 10 * 1024 ** 3
    assert is_user_over_limit(None, ten_gb * 3, 0) is False
    assert is_user_over_limit(10, 1024, ten_gb - 2048) is False
    assert is_user_over_limit(10, 1024, ten_gb - 1024) is True


def test_vless_link_format():
    user = SimpleNamespace(name="alice", uuid="11111111-1111-4111-8111-111111111111")
    uri = build_vless_link(user, _srv())
    assert uri.startswith("vless://11111111-1111-4111-8111-111111111111@vpn.example.com:443?")
    assert "security=reality" in uri
    assert "flow=xtls-rprx-vision" in uri
    assert "sni=www.microsoft.com" in uri
    assert uri.endswith("#alice")


def test_config_filters_ineligible_users():
    now = datetime(2026, 12, 19, 12, 0, tzinfo=timezone.utc)
    users = [
        SimpleNamespace(name="active", uuid="11111111-1111-4111-8111-111111111111", enabled=True, traffic_limit_gb=10, upload_bytes=0, download_bytes=0, expires_at="2027-01-01"),
        SimpleNamespace(name="disabled", uuid="22222222-2222-4222-8222-222222222222", enabled=False, traffic_limit_gb=10, upload_bytes=0, download_bytes=0, expires_at="2027-01-01"),
        SimpleNamespace(name="expired", uuid="33333333-3333-4333-8333-333333333333", enabled=True, traffic_limit_gb=10, upload_bytes=0, download_bytes=0, expires_at="2026-01-01"),
        SimpleNamespace(name="overlimit", uuid="44444444-4444-4444-8444-444444444444", enabled=True, traffic_limit_gb=1, upload_bytes=0, download_bytes=2 * 1024 ** 3, expires_at="2027-01-01"),
    ]
    assert [u.name for u in users if is_user_eligible(u, now)] == ["active"]
    cfg = build_xray_config(users, _srv(), now)
    vless = next(i for i in cfg["inbounds"] if i["protocol"] == "vless")
    assert [c["email"] for c in vless["settings"]["clients"]] == ["active"]
