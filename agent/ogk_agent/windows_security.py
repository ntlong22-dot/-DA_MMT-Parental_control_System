from __future__ import annotations

import os
import getpass
from pathlib import Path


def secure_agent_path(path: Path, *, directory: bool, allow_current_user: bool = False) -> None:
    if os.name != "nt":
        return

    import ntsecuritycon
    import win32security

    acl = win32security.ACL()
    inheritance = 0
    if directory:
        inheritance = win32security.OBJECT_INHERIT_ACE | win32security.CONTAINER_INHERIT_ACE
    accounts = ["SYSTEM", "BUILTIN\\Administrators"]
    if allow_current_user:
        accounts.append(getpass.getuser())
    for account in accounts:
        sid, _, _ = win32security.LookupAccountName(None, account)
        acl.AddAccessAllowedAceEx(
            win32security.ACL_REVISION_DS,
            inheritance,
            ntsecuritycon.FILE_ALL_ACCESS,
            sid,
        )

    security_information = (
        win32security.DACL_SECURITY_INFORMATION | win32security.PROTECTED_DACL_SECURITY_INFORMATION
    )
    win32security.SetNamedSecurityInfo(
        str(path),
        win32security.SE_FILE_OBJECT,
        security_information,
        None,
        None,
        acl,
        None,
    )
