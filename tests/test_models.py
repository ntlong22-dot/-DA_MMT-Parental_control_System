from uuid import uuid4

import pytest

from ogk_agent.models import AgentEvent, normalize_domain, validate_policy_payload


def test_event_rejects_full_url_as_subject():
    with pytest.raises(ValueError, match="URL path"):
        AgentEvent(
            ts="2026-11-22T09:30:00Z",
            device_id=str(uuid4()),
            child_id=str(uuid4()),
            type="domain_query",
            subject="https://example.test/path",
            duration_sec=0,
            policy_id=None,
        )


def test_domain_normalization_handles_idn_and_trailing_dot():
    assert normalize_domain("BÜCHER.example.") == "xn--bcher-kva.example"


def test_policy_payload_rejects_malformed_schedule():
    payload = {
        "timezone": "Asia/Ho_Chi_Minh",
        "daily_quota_sec": {"weekday": 5400, "weekend": 5400},
        "weekly_schedule": {"resolution_minutes": 30, "days": ["1" * 47] * 7},
        "applications": {"mode": "block_list", "rules": []},
        "domains": {"default_action": "allow", "rules": [], "safesearch": True},
    }
    with pytest.raises(ValueError, match="seven 48-bit"):
        validate_policy_payload(payload)


def test_policy_payload_rejects_unknown_timezone():
    payload = {
        "timezone": "Not/A_Timezone",
        "daily_quota_sec": {"weekday": 5400, "weekend": 5400},
        "weekly_schedule": {"resolution_minutes": 30, "days": ["1" * 48] * 7},
        "applications": {"mode": "block_list", "rules": []},
        "domains": {"default_action": "allow", "rules": [], "safesearch": True},
    }
    with pytest.raises(ValueError, match="IANA timezone"):
        validate_policy_payload(payload)
