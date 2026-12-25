import hashlib
from pathlib import Path
from uuid import uuid4

from ogk_agent.policy import VerifiedPolicy
from ogk_agent.process_controller import ProcessController, executable_sha256


def _policy(blocked_name, blocked_hash):
    return VerifiedPolicy(
        policy_id=str(uuid4()),
        version=1,
        issued_at="2026-11-22T09:00:00Z",
        expires_at="2026-11-29T09:00:00Z",
        payload={
            "applications": {
                "mode": "block_list",
                "rules": [{"name": blocked_name, "sha256": blocked_hash, "action": "block"}],
            }
        },
    )


def test_process_policy_matches_name_and_file_hash(tmp_path):
    image = tmp_path / "renamed-game.exe"
    image.write_bytes(b"known executable bytes")
    digest = hashlib.sha256(image.read_bytes()).hexdigest()
    terminated = []
    recorded = []
    explained = []
    controller = ProcessController(terminated.append, recorded.append, explained.append)

    action = controller.enforce(42, "game.exe", image, _policy("notepad.exe", digest))
    assert action == "block"
    assert terminated == [42]
    assert recorded == ["game.exe"]
    assert explained == ["game.exe"]


def test_process_hash_is_stable_across_chunked_reads(tmp_path: Path):
    image = tmp_path / "sample.exe"
    image.write_bytes(b"a" * (1024 * 1024 + 3))
    assert executable_sha256(image) == hashlib.sha256(image.read_bytes()).hexdigest()
