from __future__ import annotations

import ctypes
import sys
from datetime import datetime, timedelta, timezone
from time import monotonic

from .models import parse_timestamp


class ServerClock:
    def __init__(self):
        self._server_anchor: datetime | None = None
        self._wall_anchor: datetime | None = None
        self._monotonic_anchor: float | None = None
        self._uptime_anchor: float | None = None
        self._boot_changed = False

    def synchronize(
        self,
        server_time: str,
        *,
        wall_time: datetime | None = None,
        monotonic_now: float | None = None,
        uptime_now: float | None = None,
    ) -> None:
        self._server_anchor = parse_timestamp(server_time).astimezone(timezone.utc)
        wall = wall_time or datetime.now(timezone.utc)
        if wall.utcoffset() is None:
            raise ValueError("wall clock time must include a timezone")
        self._wall_anchor = wall.astimezone(timezone.utc)
        self._monotonic_anchor = monotonic() if monotonic_now is None else monotonic_now
        self._uptime_anchor = system_uptime_seconds() if uptime_now is None else uptime_now
        self._boot_changed = False

    def restore(
        self,
        server_time: str,
        wall_time: str,
        *,
        monotonic_now: float | None = None,
        saved_uptime: float | None = None,
        uptime_now: float | None = None,
    ) -> None:
        self._server_anchor = parse_timestamp(server_time).astimezone(timezone.utc)
        self._wall_anchor = parse_timestamp(wall_time).astimezone(timezone.utc)
        self._monotonic_anchor = monotonic() if monotonic_now is None else monotonic_now
        current_uptime = system_uptime_seconds() if uptime_now is None else uptime_now
        self._uptime_anchor = current_uptime
        self._boot_changed = saved_uptime is None or current_uptime < saved_uptime
        if not self._boot_changed:
            restored_elapsed = current_uptime - saved_uptime
            self._server_anchor += timedelta(seconds=restored_elapsed)
            self._wall_anchor += timedelta(seconds=restored_elapsed)

    @property
    def synchronized(self) -> bool:
        return self._server_anchor is not None

    @property
    def boot_changed(self) -> bool:
        return self._boot_changed

    def now(
        self,
        *,
        monotonic_now: float | None = None,
        uptime_now: float | None = None,
        wall_now: datetime | None = None,
    ) -> datetime:
        wall = wall_now or datetime.now(timezone.utc)
        if self._server_anchor is None or self._monotonic_anchor is None:
            return wall.astimezone(timezone.utc)
        tick = monotonic() if monotonic_now is None else monotonic_now
        elapsed = tick - self._monotonic_anchor
        if elapsed < 0:
            raise ValueError("monotonic clock moved backwards")
        uptime = system_uptime_seconds() if uptime_now is None else uptime_now
        uptime_elapsed = max(0.0, uptime - self._uptime_anchor) if self._uptime_anchor is not None else 0.0
        return self._server_anchor + timedelta(seconds=max(elapsed, uptime_elapsed))

    def wall_clock_offset_sec(
        self,
        *,
        monotonic_now: float | None = None,
        uptime_now: float | None = None,
        wall_now: datetime | None = None,
    ) -> float | None:
        if self._wall_anchor is None or self._uptime_anchor is None:
            return None
        wall = wall_now or datetime.now(timezone.utc)
        uptime = system_uptime_seconds() if uptime_now is None else uptime_now
        elapsed = max(0.0, uptime - self._uptime_anchor)
        expected_wall = self._wall_anchor + timedelta(seconds=elapsed)
        return (wall.astimezone(timezone.utc) - expected_wall).total_seconds()


def system_uptime_seconds() -> float:
    if sys.platform == "win32":
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.GetTickCount64.restype = ctypes.c_ulonglong
        return kernel32.GetTickCount64() / 1000
    return monotonic()
