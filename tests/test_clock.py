from datetime import datetime, timezone

from ogk_agent.clock import ServerClock


def test_server_clock_advances_from_monotonic_time_when_wall_clock_changes():
    clock = ServerClock()
    clock.synchronize(
        "2026-12-25T12:00:00Z",
        wall_time=datetime(2026, 12, 25, 12, 0, tzinfo=timezone.utc),
        monotonic_now=100.0,
        uptime_now=100.0,
    )

    estimated = clock.now(
        monotonic_now=160.0,
        uptime_now=160.0,
        wall_now=datetime(2020, 1, 1, tzinfo=timezone.utc),
    )
    assert estimated == datetime(2026, 12, 25, 12, 1, tzinfo=timezone.utc)
    assert clock.wall_clock_offset_sec(
        monotonic_now=160.0,
        uptime_now=160.0,
        wall_now=datetime(2020, 1, 1, tzinfo=timezone.utc),
    ) < -200_000_000


def test_server_clock_uses_wall_time_until_first_sync():
    clock = ServerClock()
    expected = datetime(2026, 12, 25, tzinfo=timezone.utc)
    assert clock.now(wall_now=expected) == expected


def test_restored_clock_advances_by_system_uptime_and_detects_reboot():
    clock = ServerClock()
    clock.restore(
        "2026-12-25T12:00:00Z",
        "2026-12-25T12:00:00Z",
        saved_uptime=1000,
        uptime_now=1600,
        monotonic_now=20,
    )
    assert not clock.boot_changed
    assert clock.now(uptime_now=1605, monotonic_now=25) == datetime(
        2026, 12, 25, 12, 10, 5, tzinfo=timezone.utc
    )
    assert clock.wall_clock_offset_sec(
        uptime_now=1605,
        wall_now=datetime(2026, 12, 25, 12, 10, 5, tzinfo=timezone.utc),
    ) == 0

    rebooted = ServerClock()
    rebooted.restore(
        "2026-12-25T12:00:00Z",
        "2026-12-25T12:00:00Z",
        saved_uptime=1000,
        uptime_now=3,
        monotonic_now=5,
    )
    assert rebooted.boot_changed
