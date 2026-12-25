import base64
from datetime import datetime, timezone
from uuid import uuid4

import pytest
import rfc8785
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from ogk_agent.policy import PolicyError, VerifiedPolicy, application_action, domain_action, schedule_allows


@pytest.fixture
def signed_policy():
    private_key = Ed25519PrivateKey.generate()
    document = {
        "policy_id": str(uuid4()),
        "version": 2,
        "issued_at": "2026-11-22T09:00:00Z",
        "expires_at": "2026-11-29T09:00:00Z",
        "payload": {
            "timezone": "Asia/Ho_Chi_Minh",
            "daily_quota_sec": {"weekday": 5400, "weekend": 7200},
            "weekly_schedule": {
                "resolution_minutes": 30,
                "days": ["1" * 48, "0" * 48, "0" * 48, "0" * 48, "0" * 48, "0" * 48, "0" * 48],
            },
            "applications": {
                "mode": "block_list",
                "rules": [{"name": "game.exe", "sha256": "a" * 64, "action": "block"}],
            },
            "domains": {
                "default_action": "allow",
                "rules": [{"domain": "example.test", "include_subdomains": True, "action": "block"}],
                "safesearch": True,
            },
        },
    }
    document["signature"] = base64.b64encode(private_key.sign(rfc8785.dumps(document))).decode("ascii")
    public_key = private_key.public_key()
    raw_public_key = public_key.public_bytes(Encoding.Raw, PublicFormat.Raw)
    return document, public_key, raw_public_key


def test_valid_policy_verifies_and_rules_match(signed_policy):
    document, public_key, _ = signed_policy
    policy = VerifiedPolicy.verify(
        document, public_key, minimum_version=1, now=datetime(2026, 11, 23, tzinfo=timezone.utc)
    )
    assert application_action(policy, "game.exe", "a" * 64) == "block"
    assert application_action(policy, "renamed-game.exe", "a" * 64) == "block"
    assert application_action(policy, "other.exe", "b" * 64) == "allow"
    assert domain_action(policy, "video.example.test") == "block"
    assert schedule_allows(policy, 0, 30)
    assert not schedule_allows(policy, 1, 30)


def test_invalid_signature_and_downgrade_are_rejected(signed_policy):
    document, public_key, _ = signed_policy
    tampered = {**document, "payload": {**document["payload"], "timezone": "UTC"}}
    with pytest.raises(PolicyError):
        VerifiedPolicy.verify(tampered, public_key, now=datetime(2026, 11, 23, tzinfo=timezone.utc))
    with pytest.raises(PolicyError, match="rollback"):
        VerifiedPolicy.verify(
            document, public_key, minimum_version=3, now=datetime(2026, 11, 23, tzinfo=timezone.utc)
        )


def test_expired_policy_is_rejected(signed_policy):
    document, public_key, _ = signed_policy
    with pytest.raises(PolicyError, match="expired"):
        VerifiedPolicy.verify(
            document, public_key, now=datetime(2026, 11, 30, tzinfo=timezone.utc)
        )
    cached = VerifiedPolicy.verify(
        document,
        public_key,
        now=datetime(2026, 11, 30, tzinfo=timezone.utc),
        allow_expired=True,
    )
    assert cached.version == document["version"]
