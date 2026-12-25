from __future__ import annotations

import threading
from datetime import datetime, timezone
from typing import Any, Callable

import httpx
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from . import __version__
from .clock import ServerClock, system_uptime_seconds
from .client import AgentAPI
from .events import utc_now
from .models import parse_timestamp
from .policy import VerifiedPolicy
from .settings import new_install_id
from .store import AgentStore


class AgentCoordinator:
    def __init__(self, api: AgentAPI, store: AgentStore, policy_public_key: Ed25519PublicKey):
        self.api = api
        self.store = store
        self.policy_public_key = policy_public_key
        self.clock = ServerClock()
        self._auth_lock = threading.RLock()
        saved_server_time = self.store.get_metadata("last_server_time")
        saved_wall_time = self.store.get_metadata("last_server_wall_time")
        if saved_server_time and saved_wall_time:
            saved_uptime = self.store.get_metadata("last_server_uptime")
            self.clock.restore(
                saved_server_time,
                saved_wall_time,
                saved_uptime=float(saved_uptime) if saved_uptime else None,
            )
        access_token = self.store.get_secret("access_token")
        if access_token:
            self.api.set_access_token(access_token)

    def enroll(self, pairing_code: str) -> VerifiedPolicy:
        install_id = self.store.get_metadata("install_id")
        if install_id is None:
            install_id = new_install_id()
            self.store.set_metadata("install_id", install_id)

        result = self.api.enroll(pairing_code, install_id, __version__)
        for field in ("device_id", "child_id", "access_token", "refresh_token"):
            if not isinstance(result.get(field), str) or not result[field]:
                raise ValueError(f"enrollment response is missing {field}")
        self.store.set_metadata("device_id", result["device_id"])
        self.store.set_metadata("child_id", result["child_id"])
        self.store.set_secret("access_token", result["access_token"])
        self.store.set_secret("refresh_token", result["refresh_token"])
        self.api.set_access_token(result["access_token"])
        if isinstance(result.get("server_time"), str):
            self._synchronize_clock(result["server_time"])

        # Always fetch the complete policy: the draft enrollment policy omits
        # issued_at, which is part of the signed canonical document.
        policy_document = self._authorized(self.api.get_policy)
        return self.accept_policy(policy_document)

    def refresh_access_token(self) -> None:
        refresh_token = self.store.get_secret("refresh_token")
        if not refresh_token:
            raise RuntimeError("device is not enrolled; refresh token is unavailable")
        result = self.api.refresh(refresh_token)
        for field in ("access_token", "refresh_token"):
            if not isinstance(result.get(field), str) or not result[field]:
                raise ValueError(f"refresh response is missing {field}")
        self.store.set_secret("access_token", result["access_token"])
        self.store.set_secret("refresh_token", result["refresh_token"])
        self.api.set_access_token(result["access_token"])

    def accept_policy(self, document: dict[str, Any]) -> VerifiedPolicy:
        current = self.store.latest_policy()
        minimum_version = current["version"] if current else 0
        policy = VerifiedPolicy.verify(
            document,
            self.policy_public_key,
            minimum_version=minimum_version,
            now=self.clock.now(),
        )
        self.store.save_policy(policy.version, document)
        return policy

    def load_cached_policy(self, now: datetime | None = None) -> VerifiedPolicy | None:
        document = self.store.latest_policy()
        if document is None:
            return None
        return VerifiedPolicy.verify(
            document,
            self.policy_public_key,
            minimum_version=document["version"],
            now=now or self.clock.now(),
            allow_expired=True,
        )

    def heartbeat(
        self,
        *,
        status: str,
        quota_used_sec: int,
        command_handler: Callable[[dict[str, Any]], str],
    ) -> dict[str, Any]:
        current_policy = self.load_cached_policy()
        policy_version = current_policy.version if current_policy else 0
        result = self._authorized(
            lambda: self.api.heartbeat(
                status=status,
                policy_version=policy_version,
                quota_used_sec=quota_used_sec,
                client_time=_utc_now(),
            )
        )
        server_version = result.get("policy_version")
        if not isinstance(server_version, int) or isinstance(server_version, bool):
            raise ValueError("heartbeat response has an invalid policy_version")
        server_time = result.get("server_time")
        if not isinstance(server_time, str):
            raise ValueError("heartbeat response is missing server_time")
        self._synchronize_clock(server_time)
        if server_version > policy_version:
            self.accept_policy(self._authorized(self.api.get_policy))

        commands = result.get("commands")
        if not isinstance(commands, list):
            raise ValueError("heartbeat response commands must be a list")
        for command in commands:
            status = command_handler(command)
            if status not in {"applied", "rejected", "expired", "failed"}:
                raise ValueError("command handler returned an unsupported acknowledgement status")
            self.acknowledge_command(command["command_id"], status, _utc_now())
        return result

    def flush_one_event_batch(self) -> int:
        batch = self.store.next_batch()
        if batch is None:
            return 0
        result = self._authorized(
            lambda: self.api.send_batch(batch.batch_id, [event.as_dict() for event in batch.events])
        )
        accepted = result.get("accepted")
        rejected = result.get("rejected")
        if (
            not isinstance(accepted, int)
            or isinstance(accepted, bool)
            or not isinstance(rejected, int)
            or isinstance(rejected, bool)
            or accepted != len(batch.events)
            or rejected != 0
        ):
            raise RuntimeError("server did not accept the complete event batch; local batch retained")
        self.store.acknowledge_batch(batch.batch_id)
        return accepted

    def request_unlock(self) -> dict[str, Any]:
        return self._authorized(self.api.request_unlock)

    def acknowledge_command(self, command_id: str, status: str, applied_at: str) -> dict[str, Any]:
        return self._authorized(lambda: self.api.acknowledge_command(command_id, status, applied_at))

    def _authorized(self, operation: Callable[[], Any]) -> Any:
        with self._auth_lock:
            try:
                return operation()
            except httpx.HTTPStatusError as exc:
                if exc.response.status_code != 401:
                    raise
            self.refresh_access_token()
            return operation()

    def _synchronize_clock(self, server_time: str) -> None:
        wall_time = utc_now()
        self.clock.synchronize(server_time, wall_time=parse_timestamp(wall_time))
        self.store.set_metadata("last_server_time", server_time)
        self.store.set_metadata("last_server_wall_time", wall_time)
        self.store.set_metadata("last_server_uptime", str(system_uptime_seconds()))


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
