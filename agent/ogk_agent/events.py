from __future__ import annotations

from datetime import datetime, timezone
from uuid import UUID

from .models import AgentEvent
from .store import AgentStore


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def record_event(
    store: AgentStore,
    event_type: str,
    subject: str,
    *,
    duration_sec: int = 0,
    policy_id: str | None = None,
) -> None:
    device_id = store.get_metadata("device_id")
    child_id = store.get_metadata("child_id")
    if not device_id or not child_id:
        return
    UUID(device_id)
    UUID(child_id)
    event = AgentEvent(
        ts=utc_now(),
        device_id=device_id,
        child_id=child_id,
        type=event_type,
        subject=subject,
        duration_sec=duration_sec,
        policy_id=policy_id,
    )
    store.enqueue_event(event)
