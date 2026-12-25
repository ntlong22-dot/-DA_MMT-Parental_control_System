from __future__ import annotations

import threading
from datetime import datetime, timezone
from typing import Callable
from uuid import UUID

from .store import AgentStore


class CommandProcessor:
    def __init__(
        self,
        store: AgentStore,
        *,
        set_locked: Callable[[bool], None],
        grant_seconds: Callable[[str, int], None],
        now_provider: Callable[[], datetime] | None = None,
    ):
        self.store = store
        self.set_locked = set_locked
        self.grant_seconds = grant_seconds
        self.now_provider = now_provider or (lambda: datetime.now(timezone.utc))
        self._lock = threading.Lock()

    def apply(self, command: dict) -> str:
        with self._lock:
            return self._apply(command)

    def _apply(self, command: dict) -> str:
        command_id = command.get("command_id")
        if not isinstance(command_id, str):
            return "rejected"
        try:
            UUID(command_id)
        except ValueError:
            return "rejected"

        previously_processed = self.store.command_status(command_id)
        if previously_processed:
            return previously_processed

        try:
            expires = _parse_utc(command["expires_at"])
            command_type = command["type"]
            parameters = command["parameters"]
            if not isinstance(parameters, dict):
                raise ValueError("parameters must be an object")
        except (KeyError, TypeError, ValueError):
            self.store.record_command(command_id, "rejected")
            return "rejected"

        now = self.now_provider()
        if now.utcoffset() is None:
            raise ValueError("command clock must include a timezone")
        if now.astimezone(timezone.utc) >= expires:
            self.store.record_command(command_id, "expired")
            return "expired"

        try:
            if command_type == "lock" and not parameters:
                self.set_locked(True)
            elif command_type == "unlock" and not parameters:
                self.set_locked(False)
            elif command_type == "grant_time":
                minutes = parameters.get("minutes")
                if not isinstance(minutes, int) or isinstance(minutes, bool) or not 1 <= minutes <= 60:
                    raise ValueError("grant_time minutes must be between 1 and 60")
                self.grant_seconds(command_id, minutes * 60)
            else:
                raise ValueError("unsupported command")
        except ValueError:
            self.store.record_command(command_id, "rejected")
            return "rejected"
        except Exception:
            self.store.record_command(command_id, "failed")
            raise

        self.store.record_command(command_id, "applied")
        return "applied"


def _parse_utc(value: str) -> datetime:
    if not isinstance(value, str):
        raise ValueError("timestamp must be a string")
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.utcoffset() is None:
        raise ValueError("timestamp must include a timezone")
    return parsed.astimezone(timezone.utc)
