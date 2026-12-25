from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime
from typing import Any
from uuid import UUID
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

EVENT_TYPES = frozenset(
    {
        "app_start",
        "app_stop",
        "domain_query",
        "blocked_app",
        "blocked_domain",
        "quota_warning",
        "locked",
        "unlock_request",
        "override_granted",
    }
)
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_DOMAIN = re.compile(r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")


def parse_timestamp(value: str) -> datetime:
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.utcoffset() is None:
        raise ValueError("timestamp must include a UTC offset")
    return parsed


def normalize_domain(value: str) -> str:
    domain = value.rstrip(".").encode("idna").decode("ascii").lower()
    if not _DOMAIN.fullmatch(domain):
        raise ValueError("invalid domain name")
    return domain


@dataclass(frozen=True)
class AgentEvent:
    ts: str
    device_id: str
    child_id: str
    type: str
    subject: str
    duration_sec: int
    policy_id: str | None

    def __post_init__(self) -> None:
        parse_timestamp(self.ts)
        UUID(self.device_id)
        UUID(self.child_id)
        if self.policy_id is not None:
            UUID(self.policy_id)
        if self.type not in EVENT_TYPES:
            raise ValueError("unsupported event type")
        if not isinstance(self.subject, str) or not self.subject or len(self.subject) > 253:
            raise ValueError("subject must be a non-empty app name or domain")
        if any(char in self.subject for char in "/\\?#"):
            raise ValueError("subject must not contain a URL path or query")
        if not isinstance(self.duration_sec, int) or isinstance(self.duration_sec, bool) or self.duration_sec < 0:
            raise ValueError("duration_sec must be a non-negative integer")

    def as_dict(self) -> dict[str, Any]:
        return {
            "ts": self.ts,
            "device_id": self.device_id,
            "child_id": self.child_id,
            "type": self.type,
            "subject": self.subject,
            "duration_sec": self.duration_sec,
            "policy_id": self.policy_id,
        }


def validate_policy_payload(payload: dict[str, Any]) -> None:
    if not isinstance(payload, dict):
        raise ValueError("policy payload must be an object")

    timezone = payload.get("timezone")
    if not isinstance(timezone, str) or not timezone:
        raise ValueError("policy timezone is required")
    try:
        ZoneInfo(timezone)
    except ZoneInfoNotFoundError as exc:
        raise ValueError("policy timezone must be a valid IANA timezone") from exc

    quotas = payload.get("daily_quota_sec")
    if not isinstance(quotas, dict) or set(quotas) != {"weekday", "weekend"}:
        raise ValueError("daily_quota_sec must define weekday and weekend")
    if any(not isinstance(value, int) or isinstance(value, bool) or value < 0 for value in quotas.values()):
        raise ValueError("daily quotas must be non-negative integers")

    schedule = payload.get("weekly_schedule")
    if not isinstance(schedule, dict) or schedule.get("resolution_minutes") != 30:
        raise ValueError("weekly schedule resolution must be 30 minutes")
    days = schedule.get("days")
    if (
        not isinstance(days, list)
        or len(days) != 7
        or any(not isinstance(day, str) or len(day) != 48 or set(day) - {"0", "1"} for day in days)
    ):
        raise ValueError("weekly schedule must contain seven 48-bit day strings")

    applications = payload.get("applications")
    if not isinstance(applications, dict) or applications.get("mode") not in {"allow_list", "block_list"}:
        raise ValueError("applications mode must be allow_list or block_list")
    rules = applications.get("rules")
    if not isinstance(rules, list):
        raise ValueError("application rules must be a list")
    for rule in rules:
        if (
            not isinstance(rule, dict)
            or not isinstance(rule.get("name"), str)
            or not rule["name"].lower().endswith(".exe")
            or not isinstance(rule.get("sha256"), str)
            or not _SHA256.fullmatch(rule["sha256"])
            or rule.get("action") not in {"allow", "block"}
        ):
            raise ValueError("invalid application rule")

    domains = payload.get("domains")
    if not isinstance(domains, dict) or domains.get("default_action") not in {"allow", "block"}:
        raise ValueError("domains default_action must be allow or block")
    domain_rules = domains.get("rules")
    if not isinstance(domain_rules, list):
        raise ValueError("domain rules must be a list")
    for rule in domain_rules:
        if (
            not isinstance(rule, dict)
            or not isinstance(rule.get("domain"), str)
            or rule.get("action") not in {"allow", "block"}
            or not isinstance(rule.get("include_subdomains"), bool)
        ):
            raise ValueError("invalid domain rule")
        normalize_domain(rule["domain"])
    if not isinstance(domains.get("safesearch"), bool):
        raise ValueError("domains.safesearch must be boolean")
