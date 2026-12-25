from uuid import uuid4

from ogk_agent.models import AgentEvent
from ogk_agent.store import AgentStore


class TestProtector:
    def protect(self, plaintext: bytes) -> bytes:
        return b"protected:" + plaintext

    def unprotect(self, ciphertext: bytes) -> bytes:
        return ciphertext.removeprefix(b"protected:")


def _event(subject="example.test"):
    return AgentEvent(
        ts="2026-11-22T09:30:00Z",
        device_id=str(uuid4()),
        child_id=str(uuid4()),
        type="domain_query",
        subject=subject,
        duration_sec=0,
        policy_id=None,
    )


def test_secret_and_policy_persist(tmp_path):
    store = AgentStore(tmp_path / "agent.sqlite3", TestProtector(), secure_permissions=False)
    store.set_secret("refresh_token", "opaque")
    assert store.get_secret("refresh_token") == "opaque"
    store.save_policy(1, {"version": 1})
    assert store.latest_policy() == {"version": 1}


def test_daily_usage_accumulates_and_is_stored_by_local_date(tmp_path):
    store = AgentStore(tmp_path / "agent.sqlite3", TestProtector(), secure_permissions=False)
    assert store.usage_for_date("2026-11-22") == 0
    assert store.add_usage_seconds("2026-11-22", 30) == 30
    assert store.add_usage_seconds("2026-11-22", 12) == 42
    assert store.usage_for_date("2026-11-23") == 0


def test_local_events_expire_after_ninety_days(tmp_path):
    from datetime import datetime, timezone

    store = AgentStore(tmp_path / "agent.sqlite3", TestProtector(), secure_permissions=False)
    old_event = AgentEvent(
        ts="2026-01-01T00:00:00Z",
        device_id=str(uuid4()),
        child_id=str(uuid4()),
        type="domain_query",
        subject="example.test",
        duration_sec=0,
        policy_id=None,
    )
    recent_event = AgentEvent(
        ts="2026-12-01T00:00:00Z",
        device_id=str(uuid4()),
        child_id=str(uuid4()),
        type="domain_query",
        subject="school.test",
        duration_sec=0,
        policy_id=None,
    )
    store.enqueue_event(old_event)
    store.enqueue_event(recent_event)

    assert store.purge_expired_events(datetime(2026, 12, 25, tzinfo=timezone.utc)) == 1
    batch = store.next_batch()
    assert batch is not None
    assert [event.subject for event in batch.events] == ["school.test"]


def test_batch_id_is_stable_until_acknowledged(tmp_path):
    store = AgentStore(tmp_path / "agent.sqlite3", TestProtector(), secure_permissions=False)
    store.enqueue_event(_event())

    first = store.next_batch()
    retry = store.next_batch()
    assert first is not None
    assert retry is not None
    assert first.batch_id == retry.batch_id
    assert first.events == retry.events

    store.acknowledge_batch(first.batch_id)
    assert store.next_batch() is None


def test_policy_store_rejects_rollback(tmp_path):
    store = AgentStore(tmp_path / "agent.sqlite3", TestProtector(), secure_permissions=False)
    store.save_policy(4, {"version": 4})
    try:
        store.save_policy(3, {"version": 3})
    except ValueError as exc:
        assert "rollback" in str(exc)
    else:
        raise AssertionError("policy rollback was accepted")


def test_policy_store_rejects_conflicting_same_version(tmp_path):
    store = AgentStore(tmp_path / "agent.sqlite3", TestProtector(), secure_permissions=False)
    store.save_policy(4, {"version": 4, "value": "original"})
    try:
        store.save_policy(4, {"version": 4, "value": "changed"})
    except ValueError as exc:
        assert "conflicting" in str(exc)
    else:
        raise AssertionError("same-version policy replacement was accepted")
