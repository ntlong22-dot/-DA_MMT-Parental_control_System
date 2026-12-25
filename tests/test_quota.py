from datetime import datetime, timezone
from uuid import uuid4

import rfc8785
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ogk_agent.policy import VerifiedPolicy
from ogk_agent.quota import UsageCounter, evaluate_usage
import base64


def _policy(expires_at="2026-11-29T09:00:00Z"):
    private = Ed25519PrivateKey.generate()
    document = {
        "policy_id": str(uuid4()),
        "version": 1,
        "issued_at": "2026-11-22T09:00:00Z",
        "expires_at": expires_at,
        "payload": {
            "timezone": "Asia/Ho_Chi_Minh",
            "daily_quota_sec": {"weekday": 5400, "weekend": 7200},
            "weekly_schedule": {"resolution_minutes": 30, "days": ["1" * 48] * 7},
            "applications": {"mode": "block_list", "rules": []},
            "domains": {"default_action": "allow", "rules": [], "safesearch": True},
        },
    }
    document["signature"] = base64.b64encode(private.sign(rfc8785.dumps(document))).decode("ascii")
    return VerifiedPolicy.verify(
        document, private.public_key(), now=datetime(2026, 11, 23, tzinfo=timezone.utc)
    )


def test_usage_counter_caps_samples_and_counts_only_active_time():
    counter = UsageCounter(used_sec=20)
    counter.tick(10.0, active=True)
    assert counter.tick(15.0, active=False) == 22
    assert counter.tick(45.0, active=True) == 22
    assert counter.tick(48.0, active=True) == 24


def test_usage_counter_does_not_discard_fractional_ticks():
    counter = UsageCounter()
    counter.tick(0.0, active=True)
    for tick in range(1, 21):
        counter.tick(tick / 2, active=True)
    assert counter.used_sec == 10


def test_usage_counter_does_not_count_long_unobserved_sleep_or_stall():
    counter = UsageCounter()
    counter.tick(0.0, active=True)
    assert counter.tick(3600.0, active=True) == 2


def test_quota_grace_and_warnings():
    policy = _policy()
    now = datetime(2026, 11, 23, 9, 0, tzinfo=timezone.utc)
    warning = evaluate_usage(policy, now=now, used_sec=4800)
    assert 600 in warning.warnings
    assert not warning.should_lock

    grace = evaluate_usage(policy, now=now, used_sec=5400)
    assert grace.remaining_sec == 0
    assert grace.grace_remaining_sec == 60
    assert not grace.should_lock
    locked = evaluate_usage(policy, now=now, used_sec=5460)
    assert locked.grace_remaining_sec == 0
    assert locked.should_lock


def test_parent_grant_extends_daily_quota():
    policy = _policy()
    now = datetime(2026, 11, 23, 9, 0, tzinfo=timezone.utc)
    decision = evaluate_usage(policy, now=now, used_sec=5400, bonus_sec=900)
    assert decision.remaining_sec == 900
    assert not decision.should_lock


def test_expired_cached_policy_fails_open():
    policy = _policy()
    decision = evaluate_usage(
        policy, now=datetime(2026, 11, 30, tzinfo=timezone.utc), used_sec=5400
    )
    assert not decision.enforcing
    assert not decision.should_lock
    assert decision.reason == "policy_expired_fail_open"
