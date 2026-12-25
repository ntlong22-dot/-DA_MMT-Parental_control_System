from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Callable

from .policy import VerifiedPolicy, application_action


class ProcessImageUnavailable(RuntimeError):
    pass


def executable_sha256(path: str | Path) -> str:
    digest = hashlib.sha256()
    try:
        with Path(path).open("rb") as executable:
            for chunk in iter(lambda: executable.read(1024 * 1024), b""):
                digest.update(chunk)
    except OSError as exc:
        raise ProcessImageUnavailable(f"cannot read executable image {path}") from exc
    return digest.hexdigest()


class ProcessController:
    def __init__(
        self,
        terminate: Callable[[int], None],
        record_blocked: Callable[[str], None],
        show_block_reason: Callable[[str], None],
    ):
        self._terminate = terminate
        self._record_blocked = record_blocked
        self._show_block_reason = show_block_reason

    def enforce(
        self,
        pid: int,
        process_name: str,
        executable_path: str | Path,
        policy: VerifiedPolicy,
    ) -> str:
        if pid <= 0 or not process_name.lower().endswith(".exe"):
            raise ValueError("a positive PID and Windows executable name are required")
        digest = executable_sha256(executable_path)
        action = application_action(policy, process_name, digest)
        if action == "block":
            self._terminate(pid)
            self._record_blocked(process_name)
            self._show_block_reason(process_name)
        return action
