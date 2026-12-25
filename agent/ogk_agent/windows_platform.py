from __future__ import annotations

import ctypes
import os
import sys
from ctypes import wintypes


class WindowsPlatformError(RuntimeError):
    pass


def is_user_active(idle_limit_seconds: int = 300) -> bool:
    if sys.platform != "win32":
        return False

    class LASTINPUTINFO(ctypes.Structure):
        _fields_ = [("cbSize", wintypes.UINT), ("dwTime", wintypes.DWORD)]

    info = LASTINPUTINFO(ctypes.sizeof(LASTINPUTINFO), 0)
    user32 = ctypes.WinDLL("user32", use_last_error=True)
    if not user32.GetLastInputInfo(ctypes.byref(info)):
        raise ctypes.WinError(ctypes.get_last_error())
    idle_ms = (user32.GetTickCount() - info.dwTime) & 0xFFFFFFFF
    return idle_ms < idle_limit_seconds * 1000 and _is_default_input_desktop(user32)


def _is_default_input_desktop(user32) -> bool:
    user32.OpenInputDesktop.restype = wintypes.HANDLE
    desktop = user32.OpenInputDesktop(0, False, 0x0001)
    if not desktop:
        return False
    try:
        needed = wintypes.DWORD()
        user32.GetUserObjectInformationW(desktop, 2, None, 0, ctypes.byref(needed))
        if not needed.value:
            return False
        name = ctypes.create_unicode_buffer(needed.value // ctypes.sizeof(ctypes.c_wchar) + 1)
        if not user32.GetUserObjectInformationW(
            desktop,
            2,
            ctypes.byref(name),
            ctypes.sizeof(name),
            ctypes.byref(needed),
        ):
            return False
        return name.value.casefold() == "default"
    finally:
        user32.CloseDesktop(desktop)


def request_graceful_shutdown() -> None:
    if os.name != "nt":
        raise WindowsPlatformError("graceful shutdown is available only on Windows")
    user32 = ctypes.WinDLL("user32", use_last_error=True)
    ewx_shutdown = 0x00000001
    reason_major_application = 0x00040000
    reason_minor_maintenance = 0x00000001
    reason_flag_planned = 0x80000000
    if not user32.ExitWindowsEx(
        ewx_shutdown,
        reason_major_application | reason_minor_maintenance | reason_flag_planned,
    ):
        raise ctypes.WinError(ctypes.get_last_error())


def current_user_processes():
    if sys.platform != "win32":
        return

    try:
        import psutil
    except ImportError as exc:
        raise WindowsPlatformError("install the optional Windows dependencies to monitor applications") from exc

    current_user = os.environ.get("USERNAME", "").casefold()
    for process in psutil.process_iter(("pid", "name", "exe", "username", "create_time")):
        try:
            if process.info["pid"] == os.getpid():
                continue
            username = (process.info.get("username") or "").rsplit("\\", 1)[-1].casefold()
            if current_user and username and username != current_user:
                continue
            if process.info.get("name") and process.info.get("exe"):
                yield (
                    process.info["pid"],
                    process.info["name"],
                    process.info["exe"],
                    process.info["create_time"],
                )
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue


def terminate_process(pid: int) -> None:
    if sys.platform != "win32":
        raise WindowsPlatformError("process enforcement is available only on Windows")
    import psutil

    try:
        process = psutil.Process(pid)
        process.terminate()
        try:
            process.wait(timeout=2)
        except psutil.TimeoutExpired:
            process.kill()
    except psutil.NoSuchProcess:
        return
    except psutil.Error as exc:
        raise WindowsPlatformError(f"could not stop process {pid}") from exc
