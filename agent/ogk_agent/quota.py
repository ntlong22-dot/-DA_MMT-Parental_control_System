from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from .policy import VerifiedPolicy, schedule_allows

WARNING_THRESHOLDS_SEC = (600, 300, 60)
GRACE_PERIOD_SEC = 60
MAX_SAMPLE_INTERVAL_SEC = 2.0


@dataclass(frozen=True)
class QuotaDecision:
    used_sec: int
    remaining_sec: int
    grace_remaining_sec: int
    warnings: tuple[int, ...]
    should_lock: bool
    reason: str | None
    enforcing: bool


class UsageCounter:
    """Monotonic session counter; callers decide whether the child is active."""

    def __init__(self, used_sec: int = 0):
        if used_sec < 0:
            raise ValueError("used_sec must be non-negative")
        self.used_sec = used_sec
        self._last_tick: float | None = None
        self._fractional_sec = 0.0
        self._was_active = False

    def tick(self, monotonic_seconds: float, active: bool) -> int:
        if self._last_tick is None:
            self._last_tick = monotonic_seconds
            self._was_active = active
            return self.used_sec
        elapsed = monotonic_seconds - self._last_tick
        if elapsed < 0:
            raise ValueError("monotonic clock moved backwards")
        self._last_tick = monotonic_seconds
        if self._was_active:
            self._fractional_sec += min(elapsed, MAX_SAMPLE_INTERVAL_SEC)
            whole_seconds = int(self._fractional_sec)
            self.used_sec += whole_seconds
            self._fractional_sec -= whole_seconds
        self._was_active = active
        return self.used_sec


def evaluate_usage(
    policy: VerifiedPolicy,
    *,
    now: datetime,
    used_sec: int,
    bonus_sec: int = 0,
) -> QuotaDecision:
    if now.utcoffset() is None:
        raise ValueError("current time must include a UTC offset")
    if used_sec < 0 or bonus_sec < 0:
        raise ValueError("used_sec and bonus_sec must be non-negative")

    expires_at = datetime.fromisoformat(policy.expires_at.replace("Z", "+00:00"))
    if now >= expires_at:
        return QuotaDecision(used_sec, 0, 0, (), False, "policy_expired_fail_open", False)

    try:
        local_now = now.astimezone(ZoneInfo(policy.payload["timezone"]))
    except (ZoneInfoNotFoundError, KeyError) as exc:
        raise ValueError("policy contains an unknown timezone") from exc

    weekday = local_now.weekday()
    minute_of_day = local_now.hour * 60 + local_now.minute
    if not schedule_allows(policy, weekday, minute_of_day):
        return QuotaDecision(used_sec, 0, 0, (), True, "outside_allowed_schedule", True)

    day_type = "weekend" if weekday >= 5 else "weekday"
    quota = policy.payload["daily_quota_sec"][day_type] + bonus_sec
    remaining = max(0, quota - used_sec)
    warnings = tuple(threshold for threshold in WARNING_THRESHOLDS_SEC if remaining <= threshold)
    grace_remaining = max(0, quota + GRACE_PERIOD_SEC - used_sec) if used_sec >= quota else 0
    should_lock = used_sec >= quota + GRACE_PERIOD_SEC
    reason = "daily_quota_exceeded" if should_lock else None
    return QuotaDecision(used_sec, remaining, grace_remaining, warnings, should_lock, reason, True)
