import hashlib
from uuid import uuid4

from ogk_agent.policy import VerifiedPolicy
from ogk_agent.process_monitor import ProcessMonitor
from ogk_agent.store import AgentStore


class Protector:
    def protect(self, value):
        return b"p" + value

    def unprotect(self, value):
        return value[1:]


def _policy(version, digest, action):
    return VerifiedPolicy(
        policy_id=str(uuid4()),
        version=version,
        issued_at="2026-12-01T00:00:00Z",
        expires_at="2027-01-01T00:00:00Z",
        payload={
            "applications": {
                "mode": "block_list",
                "rules": [{"name": "blocked.exe", "sha256": digest, "action": action}],
            }
        },
    )


def test_blocked_process_is_terminated_and_not_repeated_each_scan(tmp_path):
    image = tmp_path / "renamed.exe"
    image.write_bytes(b"binary")
    digest = hashlib.sha256(b"binary").hexdigest()
    store = AgentStore(tmp_path / "agent.sqlite3", Protector(), secure_permissions=False)
    store.set_metadata("device_id", str(uuid4()))
    store.set_metadata("child_id", str(uuid4()))
    processes = [(42, "renamed.exe", str(image), 123.0)]
    terminated = []
    notices = []
    monitor = ProcessMonitor(
        store,
        process_source=lambda: processes,
        terminate=terminated.append,
        show_block_reason=notices.append,
    )
    policy = _policy(1, digest, "block")

    monitor.scan(policy)
    monitor.scan(policy)

    assert terminated == [42]
    assert notices == ["renamed.exe"]
    batch = store.next_batch()
    assert batch is not None
    assert [event.type for event in batch.events] == ["blocked_app"]
