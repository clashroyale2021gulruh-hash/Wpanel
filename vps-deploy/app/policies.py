import json
from dataclasses import dataclass
from typing import Iterable


@dataclass
class AdminContext:
    id: int
    username: str
    role: str  # "owner" | "admin"
    can_manage_all_users: bool
    max_users: int | None
    max_total_traffic_gb: float | None
    allowed_server_ids: list[int]
    allowed_protocols: list[str]


def can_access_user(actor: AdminContext, owner_admin_id: int | None) -> bool:
    return actor.role == "owner" or actor.can_manage_all_users or owner_admin_id == actor.id


def can_access_server(actor: AdminContext, server_id: int) -> bool:
    return actor.role == "owner" or server_id in actor.allowed_server_ids


def check_user_create_limits(
    actor: AdminContext,
    owned_users: Iterable,
    traffic_limit_gb: float | None,
    server_ids: list[int],
    protocol: str,
) -> tuple[bool, str | None]:
    if actor.role == "owner":
        return True, None
    owned = list(owned_users)
    if actor.max_users is not None and len(owned) >= actor.max_users:
        return False, f"Admin user limit reached ({len(owned)}/{actor.max_users})."
    if protocol not in actor.allowed_protocols:
        return False, f"Protocol {protocol} is not permitted for your account."
    for sid in server_ids:
        if sid not in actor.allowed_server_ids:
            return False, f"Server {sid} is not permitted for your account."
    if actor.max_total_traffic_gb is not None:
        if traffic_limit_gb is None:
            return False, "A finite traffic limit is required under your admin quota."
        used_alloc = sum(
            (u.traffic_limit_gb if u.traffic_limit_gb else (u.upload_bytes + u.download_bytes) / (1024 ** 3))
            for u in owned
        )
        if used_alloc + traffic_limit_gb > actor.max_total_traffic_gb:
            return False, "Total admin traffic quota (GB) exceeded."
    return True, None


def parse_json_list(raw: str | None) -> list:
    if not raw:
        return []
    try:
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, list) else []
    except json.JSONDecodeError:
        return []
