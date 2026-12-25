import base64

import pytest

from ogk_agent.settings import AgentSettings


def test_settings_requires_https_pins_and_ed25519_public_key(monkeypatch, tmp_path):
    monkeypatch.setenv("OGK_API_BASE_URL", "https://server.example/api/v1")
    monkeypatch.setenv("OGK_SERVER_CERT_SHA256", "a" * 64)
    monkeypatch.setenv("OGK_POLICY_PUBLIC_KEY", base64.b64encode(b"k" * 32).decode())
    monkeypatch.setenv("OGK_DATA_DIR", str(tmp_path))

    settings = AgentSettings.from_environment()
    assert settings.api_base_url.endswith("/api/v1")
    assert settings.database_path.parent == tmp_path
    assert settings.policy_public_key == b"k" * 32


def test_settings_rejects_missing_certificate_pin(monkeypatch):
    monkeypatch.setenv("OGK_API_BASE_URL", "https://server.example/api/v1")
    monkeypatch.delenv("OGK_SERVER_CERT_SHA256", raising=False)
    monkeypatch.setenv("OGK_POLICY_PUBLIC_KEY", base64.b64encode(b"k" * 32).decode())
    with pytest.raises(ValueError, match="SHA-256 pins"):
        AgentSettings.from_environment()


def test_settings_requires_api_v1_prefix(monkeypatch):
    monkeypatch.setenv("OGK_API_BASE_URL", "https://server.example")
    with pytest.raises(ValueError, match="/api/v1"):
        AgentSettings.from_environment()


def test_settings_rejects_invalid_timezone(monkeypatch):
    monkeypatch.setenv("OGK_API_BASE_URL", "https://server.example/api/v1")
    monkeypatch.setenv("OGK_SERVER_CERT_SHA256", "a" * 64)
    monkeypatch.setenv("OGK_POLICY_PUBLIC_KEY", base64.b64encode(b"k" * 32).decode())
    monkeypatch.setenv("OGK_TIMEZONE", "Not/A-Timezone")
    with pytest.raises(ValueError, match="IANA timezone"):
        AgentSettings.from_environment()
