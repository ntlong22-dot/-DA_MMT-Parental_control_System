from uuid import uuid4

from ogk_agent.commands import CommandProcessor
from ogk_agent.store import AgentStore


class Protector:
    def protect(self, plaintext):
        return b"p" + plaintext

    def unprotect(self, ciphertext):
        return ciphertext[1:]


def test_commands_are_idempotent_and_grant_time_is_persisted(tmp_path):
    store = AgentStore(tmp_path / "agent.sqlite3", Protector(), secure_permissions=False)
    lock_changes = []
    grants = []
    processor = CommandProcessor(
        store,
        set_locked=lock_changes.append,
        grant_seconds=lambda command_id, seconds: grants.append((command_id, seconds)),
    )
    lock_id = str(uuid4())
    command = {
        "command_id": lock_id,
        "type": "lock",
        "expires_at": "2099-01-01T00:00:00Z",
        "parameters": {},
    }
    assert processor.apply(command) == "applied"
    assert processor.apply(command) == "applied"
    assert lock_changes == [True]

    grant_id = str(uuid4())
    assert processor.apply(
        {
            **command,
            "command_id": grant_id,
            "type": "grant_time",
            "parameters": {"minutes": 15},
        }
    ) == "applied"
    assert grants == [(grant_id, 900)]


def test_expired_or_malformed_command_is_not_applied(tmp_path):
    store = AgentStore(tmp_path / "agent.sqlite3", Protector(), secure_permissions=False)
    lock_changes = []
    processor = CommandProcessor(store, set_locked=lock_changes.append, grant_seconds=lambda *_: None)
    command_id = str(uuid4())
    command = {
        "command_id": command_id,
        "type": "lock",
        "expires_at": "2000-01-01T00:00:00Z",
        "parameters": {},
    }
    assert processor.apply(command) == "expired"
    assert processor.apply({**command, "command_id": str(uuid4()), "expires_at": "bad"}) == "rejected"
    assert not lock_changes
