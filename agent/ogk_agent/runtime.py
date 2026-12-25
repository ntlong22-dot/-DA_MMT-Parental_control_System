from __future__ import annotations

import asyncio
import logging
import os
import threading
from dataclasses import dataclass
from datetime import datetime, timezone
from time import monotonic
from typing import Callable, Iterable
from zoneinfo import ZoneInfo

from .commands import CommandProcessor
from .coordinator import AgentCoordinator
from .dns_proxy import start_dns_proxy
from .events import record_event
from .policy import VerifiedPolicy
from .process_monitor import ProcessMonitor
from .store import AgentStore
from .windows_platform import current_user_processes, is_user_active, request_graceful_shutdown, terminate_process

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class AgentSnapshot:
    status: str = "starting"
    used_sec: int = 0
    remaining_sec: int | None = None
    grace_remaining_sec: int = 0
    locked: bool = False
    lock_reason: str | None = None
    message: str = "OGK đang khởi động."
    policy_version: int = 0
    active: bool = False


class AgentRuntime:
    def __init__(
        self,
        coordinator: AgentCoordinator,
        store: AgentStore,
        *,
        on_update: Callable[[AgentSnapshot], None],
        on_quota_warning: Callable[[int], None],
        on_blocked_app: Callable[[str], None],
        activity_provider: Callable[[], bool] = is_user_active,
        process_provider: Callable[[], Iterable[tuple[int, str, str, float]]] = current_user_processes,
        process_terminator: Callable[[int], None] = terminate_process,
    ):
        self.coordinator = coordinator
        self.store = store
        self.on_update = on_update
        self._on_quota_warning = on_quota_warning
        self._on_blocked_app = on_blocked_app
        self.activity_provider = activity_provider
        self._snapshot = AgentSnapshot()
        self._snapshot_lock = threading.Lock()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._manual_lock = self.store.get_metadata("manual_lock") == "1"
        self._attention_reasons: set[str] = set()
        self._process_monitor = ProcessMonitor(
            store,
            process_source=process_provider,
            terminate=process_terminator,
            show_block_reason=self._on_blocked_app,
        )
        self._command_processor = CommandProcessor(
            store,
            set_locked=self._set_manual_lock,
            grant_seconds=self._grant_seconds,
            now_provider=self.coordinator.clock.now,
        )

    @property
    def snapshot(self) -> AgentSnapshot:
        with self._snapshot_lock:
            return self._snapshot

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._thread_main, name="OGK-Agent-Runtime", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=5)

    def request_more_time(self) -> None:
        threading.Thread(target=self._send_unlock_request, name="OGK-Unlock-Request", daemon=True).start()

    def request_shutdown(self) -> None:
        threading.Thread(target=self._shutdown_and_check, name="OGK-Shutdown-Request", daemon=True).start()

    def mark_attention(self, reason: str = "agent_issue") -> None:
        self._attention_reasons.add(reason)

    def apply_command(self, command: dict) -> str:
        return self._command_processor.apply(command)

    def _thread_main(self) -> None:
        try:
            asyncio.run(self._run())
        except Exception:
            logger.exception("Agent runtime stopped unexpectedly")
            self.mark_attention("runtime_crash")
            self._publish(
                AgentSnapshot(
                    status="needs_attention",
                    locked=True,
                    lock_reason="agent_error",
                    message="Đã xảy ra lỗi. Hãy báo phụ huynh kiểm tra ứng dụng OGK.",
                )
            )

    async def _run(self) -> None:
        loop = asyncio.get_running_loop()
        ws_task = asyncio.create_task(
            self._run_websocket_when_enrolled(),
            name="OGK-command-websocket",
        )
        dns_transport = None
        dns_protocol = None
        if os.environ.get("OGK_DNS_PROXY_ENABLED", "").strip() == "1":
            try:
                host = "127.0.0.1"
                port = int(os.environ.get("OGK_DNS_PORT", "53"))
                upstream_host = os.environ.get("OGK_DNS_UPSTREAM", "").strip()
                if not upstream_host:
                    raise ValueError(
                        "set OGK_DNS_UPSTREAM to a DNS resolver before enabling the local proxy"
                    )
                dns_transport, dns_protocol = await start_dns_proxy(
                    self._current_enforcing_policy,
                    self._on_domain_query,
                    upstream=(upstream_host, 53),
                    host=host,
                    port=port,
                )
                logger.info("Local DNS proxy listening on %s:%s", host, port)
            except (OSError, ValueError):
                logger.exception("DNS proxy could not start; check its port and upstream configuration")
                self.mark_attention("dns_proxy")

        next_heartbeat = 0.0
        next_flush = 0.0
        next_process_scan = 0.0
        tracked_date: str | None = None
        from .quota import UsageCounter

        usage_counter = None
        persisted_usage = 0
        warned: set[int] = set()
        last_policy_version: int | None = None
        last_network_error: str | None = None
        next_purge = 0.0

        try:
            while not self._stop.is_set():
                tick = monotonic()
                now = self.coordinator.clock.now()
                policy = self.coordinator.load_cached_policy(now=now)
                timezone_name = policy.payload["timezone"] if policy else os.environ.get("OGK_TIMEZONE", "UTC")
                local_now = now.astimezone(ZoneInfo(timezone_name))
                local_date = local_now.date().isoformat()
                if local_date != tracked_date:
                    tracked_date = local_date
                    persisted_usage = self.store.usage_for_date(local_date)
                    usage_counter = UsageCounter(persisted_usage)
                    warned.clear()

                active = self.activity_provider()
                used_sec = usage_counter.tick(tick, active)
                delta = used_sec - persisted_usage
                if delta > 0:
                    persisted_usage = self.store.add_usage_seconds(local_date, delta)
                    used_sec = persisted_usage
                    usage_counter.used_sec = persisted_usage

                remaining = None
                grace_remaining = 0
                quota_lock = False
                reason = None
                message = "Máy đang được bảo vệ. Em có thể xem thời gian và yêu cầu thêm giờ tại đây."
                policy_version = policy.version if policy else 0
                policy_is_current = bool(
                    policy
                    and not self.coordinator.clock.boot_changed
                    and now < datetime.fromisoformat(policy.expires_at.replace("Z", "+00:00"))
                )
                if self.coordinator.clock.boot_changed:
                    self.mark_attention("clock_boot")
                    message = (
                        "Máy vừa khởi động lại khi chưa đồng bộ thời gian với máy chủ; "
                        "tạm thời không áp dụng hạn chế mới."
                    )
                else:
                    self._attention_reasons.discard("clock_boot")
                if policy is None:
                    self.mark_attention("policy_missing")
                    message = "Chưa có chính sách hợp lệ. Hãy báo phụ huynh kiểm tra kết nối và ghép đôi."
                else:
                    self._attention_reasons.discard("policy_missing")
                    if policy.version != last_policy_version:
                        warned.clear()
                        last_policy_version = policy.version
                    if self.coordinator.clock.boot_changed:
                        self._attention_reasons.discard("policy_expired")
                    elif not policy_is_current:
                        self.mark_attention("policy_expired")
                        message = "Chính sách đã hết hạn. Tạm thời không áp dụng hạn chế mới; hãy báo phụ huynh."
                    else:
                        self._attention_reasons.discard("policy_expired")
                        decision = _evaluate(policy, now, used_sec, self.store.daily_grant_seconds(local_date))
                        remaining = decision.remaining_sec
                        grace_remaining = decision.grace_remaining_sec
                        quota_lock = decision.should_lock
                        reason = decision.reason
                        for threshold in decision.warnings:
                            if threshold not in warned:
                                warned.add(threshold)
                                self._on_quota_warning(threshold)
                                record_event(
                                    self.store,
                                    "quota_warning",
                                    "daily_quota",
                                    duration_sec=remaining,
                                    policy_id=policy.policy_id,
                                )
                        if reason == "outside_allowed_schedule":
                            message = "Hiện không nằm trong khung giờ sử dụng. Em vẫn có thể gửi yêu cầu hoặc tắt máy."
                        elif remaining == 0 and not quota_lock:
                            message = (
                                f"Đã hết giờ. Em còn {grace_remaining} giây để lưu bài trước khi nghỉ."
                            )
                        elif quota_lock:
                            message = "Đã hết thời gian sử dụng. Em vẫn có thể xin thêm giờ hoặc tắt máy an toàn."
                if self._manual_lock:
                    message = "Phụ huynh đã tạm khóa thiết bị. Em vẫn có thể gửi yêu cầu hoặc tắt máy an toàn."

                if policy and policy.version != last_policy_version:
                    last_policy_version = policy.version
                locked = self._manual_lock or quota_lock
                if locked and not self._snapshot.locked:
                    record_event(self.store, "locked", "screen_time", policy_id=policy.policy_id if policy else None)
                if not locked and self._snapshot.locked and self._manual_lock is False:
                    record_event(
                        self.store,
                        "override_granted",
                        "parent_override",
                        policy_id=policy.policy_id if policy else None,
                    )

                wall_offset = self.coordinator.clock.wall_clock_offset_sec()
                if wall_offset is not None and abs(wall_offset) > 120:
                    self.mark_attention("clock_skew")
                    message = "Đồng hồ máy lệch đáng kể so với máy chủ. Đã ghi nhận để phụ huynh kiểm tra."
                elif wall_offset is not None:
                    self._attention_reasons.discard("clock_skew")

                status = "needs_attention" if self._attention_reasons else (
                    "offline" if last_network_error else "online"
                )
                self._publish(
                    AgentSnapshot(
                        status=status,
                        used_sec=used_sec,
                        remaining_sec=remaining,
                        grace_remaining_sec=grace_remaining,
                        locked=locked,
                        lock_reason=reason or ("parent_lock" if self._manual_lock else None),
                        message=message,
                        policy_version=policy_version,
                        active=active,
                    )
                )

                if tick >= next_process_scan and policy_is_current and policy is not None:
                    next_process_scan = tick + 5
                    try:
                        await asyncio.to_thread(self._process_monitor.scan, policy)
                    except Exception:
                        logger.exception("Application enforcement scan failed")
                        self.mark_attention("application_enforcement")

                if tick >= next_heartbeat and self.store.get_secret("refresh_token"):
                    next_heartbeat = tick + 60
                    current_status = "needs_attention" if self._attention_reasons else (
                        "offline_recovered" if last_network_error else "online"
                    )
                    try:
                        await asyncio.to_thread(
                            self.coordinator.heartbeat,
                            status=current_status,
                            quota_used_sec=used_sec,
                            command_handler=self.apply_command,
                        )
                        last_network_error = None
                    except Exception as exc:
                        last_network_error = str(exc)
                        logger.warning("Heartbeat failed; continuing with cached policy: %s", exc)
                        self._publish(
                            AgentSnapshot(
                                **{
                                    **self.snapshot.__dict__,
                                    "status": "offline",
                                    "message": "Mất kết nối máy chủ. OGK tiếp tục dùng chính sách đã lưu.",
                                }
                            )
                        )

                if tick >= next_flush and self.store.get_secret("refresh_token"):
                    next_flush = tick + 10
                    try:
                        await asyncio.to_thread(self.coordinator.flush_one_event_batch)
                    except Exception as exc:
                        logger.info("Event batch remains queued for retry: %s", exc)

                if tick >= next_purge:
                    next_purge = tick + 3600
                    await asyncio.to_thread(self.store.purge_expired_events, now)

                await asyncio.sleep(1)
        finally:
            ws_task.cancel()
            await asyncio.gather(ws_task, return_exceptions=True)
            if dns_transport:
                dns_transport.close()
            if dns_protocol and dns_protocol.tcp_server:
                dns_protocol.tcp_server.close()
                await dns_protocol.tcp_server.wait_closed()

    async def _run_websocket_when_enrolled(self) -> None:
        from .realtime import run_command_socket

        while not self._stop.is_set():
            if self.store.get_secret("access_token"):
                await run_command_socket(self.coordinator, self.apply_command, self._stop.is_set)
            else:
                await asyncio.sleep(1)

    def _set_manual_lock(self, locked: bool) -> None:
        self._manual_lock = locked
        self.store.set_metadata("manual_lock", "1" if locked else "0")
        if not locked:
            policy = self.coordinator.load_cached_policy()
            record_event(
                self.store,
                "override_granted",
                "parent_override",
                policy_id=policy.policy_id if policy else None,
            )

    def _grant_seconds(self, command_id: str, seconds: int) -> None:
        policy = self.coordinator.load_cached_policy()
        timezone_name = policy.payload["timezone"] if policy else os.environ.get("OGK_TIMEZONE", "UTC")
        local_date = self.coordinator.clock.now().astimezone(ZoneInfo(timezone_name)).date().isoformat()
        self.store.grant_time(local_date, command_id, seconds)
        record_event(
            self.store,
            "override_granted",
            "additional_time",
            duration_sec=seconds,
            policy_id=policy.policy_id if policy else None,
        )

    def _send_unlock_request(self) -> None:
        try:
            self.coordinator.request_unlock()
            policy = self.coordinator.load_cached_policy()
            record_event(
                self.store,
                "unlock_request",
                "additional_time",
                policy_id=policy.policy_id if policy else None,
            )
            self._publish(
                AgentSnapshot(
                    **{
                        **self.snapshot.__dict__,
                        "message": "Đã gửi yêu cầu thêm giờ cho phụ huynh.",
                    }
                )
            )
        except Exception:
            logger.exception("Could not send child additional-time request")
            self.mark_attention()
            self._publish(
                AgentSnapshot(
                    **{
                        **self.snapshot.__dict__,
                        "message": "Chưa gửi được yêu cầu. Kiểm tra kết nối rồi thử lại.",
                    }
                )
            )

    def _shutdown_and_check(self) -> None:
        try:
            request_graceful_shutdown()
        except Exception:
            logger.exception("Windows rejected the graceful shutdown request")
            self.mark_attention()
            self._report_attention_now()
            return

        for _ in range(20):
            if self._stop.wait(1):
                return
        self.mark_attention()
        self._publish(
            AgentSnapshot(
                **{
                    **self.snapshot.__dict__,
                    "status": "needs_attention",
                    "message": "Máy vẫn đang bật sau yêu cầu tắt. Có thể ứng dụng chưa lưu/đóng được; phụ huynh cần kiểm tra.",
                }
            )
        )
        self._report_attention_now()

    def _report_attention_now(self) -> None:
        if not self.store.get_secret("refresh_token"):
            return
        try:
            self.coordinator.heartbeat(
                status="needs_attention",
                quota_used_sec=self.snapshot.used_sec,
                command_handler=self.apply_command,
            )
        except Exception:
            logger.exception("Could not report an agent issue to the parent server")

    def _on_domain_query(self, subject: str, action: str) -> None:
        policy = self._current_enforcing_policy()
        policy_id = policy.policy_id if policy else None
        record_event(self.store, "domain_query", subject, policy_id=policy_id)
        if action == "block":
            record_event(self.store, "blocked_domain", subject, policy_id=policy_id)

    def _current_enforcing_policy(self) -> VerifiedPolicy | None:
        policy = self.coordinator.load_cached_policy()
        if (
            policy
            and not self.coordinator.clock.boot_changed
            and self.coordinator.clock.now() < datetime.fromisoformat(
                policy.expires_at.replace("Z", "+00:00")
            )
        ):
            return policy
        return None

    def _publish(self, snapshot: AgentSnapshot) -> None:
        with self._snapshot_lock:
            self._snapshot = snapshot
        self.on_update(snapshot)


def _evaluate(policy: VerifiedPolicy, now: datetime, used_sec: int, bonus_sec: int):
    from .quota import evaluate_usage

    return evaluate_usage(policy, now=now, used_sec=used_sec, bonus_sec=bonus_sec)
