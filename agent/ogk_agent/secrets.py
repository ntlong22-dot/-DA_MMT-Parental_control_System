from __future__ import annotations

import sys


class SecretProtectionError(RuntimeError):
    pass


class DPAPIProtector:
    """Protect agent credentials with Windows DPAPI for the current machine account."""

    def protect(self, plaintext: bytes) -> bytes:
        if sys.platform != "win32":
            raise SecretProtectionError("DPAPI credential storage is available only on Windows")
        import win32crypt

        try:
            return win32crypt.CryptProtectData(plaintext, "OGK agent credential", None, None, None, 0)
        except Exception as exc:
            raise SecretProtectionError("Windows DPAPI could not protect the credential") from exc

    def unprotect(self, ciphertext: bytes) -> bytes:
        if sys.platform != "win32":
            raise SecretProtectionError("DPAPI credential storage is available only on Windows")
        import win32crypt

        try:
            return win32crypt.CryptUnprotectData(ciphertext, None, None, None, 0)[1]
        except Exception as exc:
            raise SecretProtectionError("Windows DPAPI could not unprotect the credential") from exc
