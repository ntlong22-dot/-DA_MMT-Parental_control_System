from __future__ import annotations

from datetime import datetime, timezone
from typing import Callable, Iterable

from .events import record_event
from .policy import VerifiedPolicy
from .process_controller import ProcessController
from .store import AgentStore

SYSTEM_SHELL_PROCESSES = frozenset(
    {
        "explorer.exe",
        "dwm.exe",
        "taskmgr.exe",
        "sihost.exe",
        "runtimebroker.exe",
        "shellexperiencehost.exe",
        "startmenuexperiencehost.exe",
        "searchhost.exe",
        "textinputhost.exe",
        "ctfmon.exe",
        "fontdrvhost.exe",
        "conhost.exe",
    }
)


class ProcessMonitor:
    def __init__(
        self,
        store: AgentStore,
        *,
        process_source: Callable[[], Iterable[tuple[int, str, str, float]]],
        terminate: Callable[[int], None],
        show_block_reason: Callable[[str], None],
    ):
        self.store = store
        self.process_source = process_source
        self._active_processes: dict[tuple[int, float], tuple[str, float]] = {}
        self._blocked_processes: set[tuple[int, float]] = set()
        self._policy_version: int | None = None
        self._controller = ProcessController(
            terminate=terminate,
            record_blocked=lambda name: self._record("blocked_app", name),
            show_block_reason=show_block_reason,
        )

    def scan(self, policy: VerifiedPolicy) -> None:
        now = datetime.now(timezone.utc).timestamp()
        policy_changed = self._policy_version != policy.version
        if policy_changed:
            self._blocked_processes.clear()
            self._policy_version = policy.version
        current: dict[tuple[int, float], tuple[str, float]] = {}
        seen: set[tuple[int, float]] = set()
        for pid, name, executable, created_at in self.process_source():
            if name.casefold() in SYSTEM_SHELL_PROCESSES:
                continue
            key = (pid, created_at)
            seen.add(key)
            if key in self._blocked_processes:
                continue
            if key in self._active_processes and not policy_changed:
                current[key] = (name, created_at)
                continue
            action = self._controller.enforce(pid, name, executable, policy)
            if action == "allow":
                current[key] = (name, created_at)
                if key in self._active_processes:
                    continue
                self._record("app_start", name)
            else:
                self._blocked_processes.add(key)

        for key, (name, created_at) in self._active_processes.items():
            if key not in current:
                self._record("app_stop", name, duration_sec=max(0, int(now - created_at)))
        self._active_processes = current
        self._blocked_processes.intersection_update(seen)

    def _record(self, event_type: str, subject: str, duration_sec: int = 0) -> None:
        policy_document = self.store.latest_policy()
        policy_id = policy_document.get("policy_id") if policy_document else None
        record_event(
            self.store,
            event_type,
            subject,
            duration_sec=duration_sec,
            policy_id=policy_id,
        )
