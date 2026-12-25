from __future__ import annotations

import base64
import binascii
import os
import re
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError


@dataclass(frozen=True)
class AgentSettings:
    api_base_url: str
    certificate_pins: tuple[str, ...]
    policy_public_key: bytes
    ca_bundle: str | None
    data_directory: Path

    @classmethod
    def from_environment(cls) -> "AgentSettings":
        base_url = os.environ.get("OGK_API_BASE_URL", "")
        parsed_url = urlsplit(base_url)
        if parsed_url.scheme != "https" or not parsed_url.hostname:
            raise ValueError("OGK_API_BASE_URL must be an HTTPS URL with a hostname")
        if not parsed_url.path.rstrip("/").endswith("/api/v1"):
            raise ValueError("OGK_API_BASE_URL must include the /api/v1 prefix")

        pins = tuple(
            pin.strip()
            for pin in os.environ.get("OGK_SERVER_CERT_SHA256", "").split(",")
            if pin.strip()
        )
        if not pins or any(not re.fullmatch(r"[0-9a-f]{64}", pin) for pin in pins):
            raise ValueError("OGK_SERVER_CERT_SHA256 must contain one or more lowercase SHA-256 pins")

        try:
            public_key = base64.b64decode(os.environ["OGK_POLICY_PUBLIC_KEY"], validate=True)
        except (KeyError, binascii.Error) as exc:
            raise ValueError("OGK_POLICY_PUBLIC_KEY must be a base64-encoded Ed25519 public key") from exc
        if len(public_key) != 32:
            raise ValueError("OGK_POLICY_PUBLIC_KEY must decode to exactly 32 bytes")

        if os.name == "nt":
            default_data_dir = Path(os.environ.get("LOCALAPPDATA", str(Path.home() / "AppData/Local"))) / "OGK"
        else:
            default_data_dir = Path.home() / ".local" / "share" / "ogk"
        data_dir = Path(os.environ.get("OGK_DATA_DIR", str(default_data_dir)))
        timezone_name = os.environ.get("OGK_TIMEZONE")
        if timezone_name:
            try:
                ZoneInfo(timezone_name)
            except ZoneInfoNotFoundError as exc:
                raise ValueError("OGK_TIMEZONE must be a valid IANA timezone") from exc
        ca_bundle = os.environ.get("OGK_CA_BUNDLE")
        if ca_bundle and not Path(ca_bundle).is_file():
            raise ValueError("OGK_CA_BUNDLE does not point to a readable CA bundle")
        return cls(base_url.rstrip("/"), pins, public_key, ca_bundle, data_dir)

    @property
    def database_path(self) -> Path:
        return self.data_directory / "agent.sqlite3"

    @property
    def tls_verify(self) -> str | bool:
        return self.ca_bundle or True


def new_install_id() -> str:
    import uuid

    return str(uuid.uuid4())
