from __future__ import annotations

import logging
import os
import sys

import win32event
import win32api
import win32process
import win32service
import win32serviceutil
import win32ts
from win32profile import CreateEnvironmentBlock, DestroyEnvironmentBlock

logger = logging.getLogger(__name__)


class OGKSupervisorService(win32serviceutil.ServiceFramework):
    _svc_name_ = "OGKAgentSupervisor"
    _svc_display_name_ = "OGK Child Agent Supervisor"
    _svc_description_ = (
        "Keeps the visible OGK child application available in the active Windows user session."
    )

    def __init__(self, args):
        super().__init__(args)
        self._stop_event = win32event.CreateEvent(None, 0, 0, None)
        self._process_handle = None

    def SvcStop(self):
        self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING)
        win32event.SetEvent(self._stop_event)
        if self._process_handle:
            try:
                win32process.TerminateProcess(self._process_handle, 0)
            except Exception:
                logger.exception("Could not stop the interactive OGK process")

    def SvcDoRun(self):
        import servicemanager

        servicemanager.LogInfoMsg("OGK supervisor service started")
        while True:
            result = win32event.WaitForSingleObject(self._stop_event, 0)
            if result == win32event.WAIT_OBJECT_0:
                return

            try:
                self._run_interactive_agent()
            except Exception as exc:
                servicemanager.LogErrorMsg(f"OGK could not start its visible user-session agent: {exc}")

            result = win32event.WaitForSingleObject(self._stop_event, 5000)
            if result == win32event.WAIT_OBJECT_0:
                return

    def _run_interactive_agent(self):
        import servicemanager
        import win32con

        session_id = win32ts.WTSGetActiveConsoleSessionId()
        if session_id == 0xFFFFFFFF:
            win32event.WaitForSingleObject(self._stop_event, 5000)
            return

        token = win32ts.WTSQueryUserToken(session_id)
        environment = None
        process_handle = None
        thread_handle = None
        try:
            environment = CreateEnvironmentBlock(token, False)
            startup = win32process.STARTUPINFO()
            startup.lpDesktop = "winsta0\\default"
            startup.dwFlags |= win32con.STARTF_USESHOWWINDOW
            startup.wShowWindow = win32con.SW_SHOWNORMAL
            pythonw = os.path.join(os.path.dirname(sys.executable), "pythonw.exe")
            executable = pythonw if os.path.isfile(pythonw) else sys.executable
            command = f'"{executable}" -m ogk_agent.tray'
            process_handle, thread_handle, _, _ = win32process.CreateProcessAsUser(
                token,
                None,
                command,
                None,
                None,
                False,
                win32con.CREATE_UNICODE_ENVIRONMENT | win32con.CREATE_NEW_PROCESS_GROUP,
                environment,
                None,
                startup,
            )
            self._process_handle = process_handle
            servicemanager.LogInfoMsg("Started visible OGK agent in the active user session")
            while True:
                wait_result = win32event.WaitForMultipleObjects(
                    [self._stop_event, process_handle],
                    False,
                    1000,
                )
                if wait_result == win32event.WAIT_OBJECT_0:
                    return
                if wait_result == win32event.WAIT_OBJECT_0 + 1:
                    exit_code = win32process.GetExitCodeProcess(process_handle)
                    servicemanager.LogErrorMsg(
                        f"Visible OGK agent exited with code {exit_code}; it will be restarted."
                    )
                    return
                if wait_result != win32event.WAIT_TIMEOUT:
                    raise RuntimeError(f"unexpected process wait result {wait_result}")
        finally:
            self._process_handle = None
            if thread_handle:
                win32api.CloseHandle(thread_handle)
            if process_handle:
                win32api.CloseHandle(process_handle)
            if environment is not None:
                DestroyEnvironmentBlock(environment)
            win32api.CloseHandle(token)


def main():
    logging.basicConfig(level=logging.INFO)
    win32serviceutil.HandleCommandLine(OGKSupervisorService)


if __name__ == "__main__":
    main()
