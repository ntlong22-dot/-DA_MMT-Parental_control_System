from __future__ import annotations

import hashlib
import hmac
import re
from typing import Any

import httpx


class CertificatePinError(httpx.TransportError):
    pass


class AgentAPI:
    def __init__(
        self,
        base_url: str,
        *,
        certificate_pins: tuple[str, ...],
        verify: str | bool = True,
        timeout: float = 15.0,
        client: httpx.Client | None = None,
    ):
        if not base_url.startswith("https://"):
            raise ValueError("agent API must use HTTPS")
        self._base_url = httpx.URL(base_url.rstrip("/") + "/")
        if verify is False:
            raise ValueError("TLS certificate verification cannot be disabled")
        self._verify = verify
        if not certificate_pins or any(not re.fullmatch(r"[0-9a-f]{64}", pin) for pin in certificate_pins):
            raise ValueError("at least one lowercase SHA-256 certificate pin is required")
        self._certificate_pins = certificate_pins
        if client is None:
            self._client = httpx.Client(
                base_url=base_url.rstrip("/") + "/",
                verify=verify,
                timeout=timeout,
                event_hooks={"response": [self._verify_certificate_pin]},
            )
        else:
            self._client = client
            self._client.event_hooks["response"].append(self._verify_certificate_pin)
        self._access_token: str | None = None

    def _verify_certificate_pin(self, response: httpx.Response) -> None:
        stream = response.extensions.get("network_stream")
        ssl_object = stream.get_extra_info("ssl_object") if stream is not None else None
        certificate = ssl_object.getpeercert(binary_form=True) if ssl_object is not None else None
        if not certificate:
            raise CertificatePinError("could not read the API server certificate for pin validation")
        fingerprint = hashlib.sha256(certificate).hexdigest()
        if not any(hmac.compare_digest(fingerprint, pin) for pin in self._certificate_pins):
            raise CertificatePinError("API server certificate pin mismatch")

    def set_access_token(self, token: str) -> None:
        self._access_token = token

    @property
    def access_token(self) -> str | None:
        return self._access_token

    @property
    def certificate_pins(self) -> tuple[str, ...]:
        return self._certificate_pins

    @property
    def base_url(self) -> httpx.URL:
        return self._base_url

    @property
    def ca_bundle(self) -> str | None:
        return self._verify if isinstance(self._verify, str) else None

    def enroll(self, pairing_code: str, install_id: str, agent_version: str) -> dict[str, Any]:
        return self._request(
            "POST",
            "/devices/enroll",
            json={
                "pairing_code": pairing_code,
                "install_id": install_id,
                "agent_version": agent_version,
            },
            authenticated=False,
        )

    def refresh(self, refresh_token: str) -> dict[str, Any]:
        return self._request(
            "POST", "/devices/token/refresh", json={"refresh_token": refresh_token}, authenticated=False
        )

    def heartbeat(self, status: str, policy_version: int, quota_used_sec: int, client_time: str) -> dict[str, Any]:
        return self._request(
            "POST",
            "/devices/heartbeat",
            json={
                "agent_version": _agent_version(),
                "policy_version": policy_version,
                "status": status,
                "quota_used_sec": quota_used_sec,
                "client_time": client_time,
            },
        )

    def get_policy(self) -> dict[str, Any]:
        return self._request("GET", "/devices/policy")

    def send_batch(self, batch_id: str, events: list[dict[str, Any]]) -> dict[str, Any]:
        return self._request(
            "POST",
            "/devices/events:batch",
            json={"events": events},
            headers={"Idempotency-Key": batch_id},
        )

    def acknowledge_command(self, command_id: str, status: str, applied_at: str) -> dict[str, Any]:
        return self._request(
            "POST",
            f"/devices/commands/{command_id}/ack",
            json={"status": status, "applied_at": applied_at},
        )

    def request_unlock(self) -> dict[str, Any]:
        return self._request("POST", "/devices/unlock-requests", json={})

    def _request(
        self,
        method: str,
        path: str,
        *,
        json: dict | None = None,
        headers: dict[str, str] | None = None,
        authenticated: bool = True,
    ) -> dict[str, Any]:
        request_headers = dict(headers or {})
        if authenticated:
            if not self._access_token:
                raise RuntimeError("device access token has not been set")
            request_headers["Authorization"] = f"Bearer {self._access_token}"
        url = self._base_url.join(path.lstrip("/"))
        response = self._client.request(method, url, json=json, headers=request_headers)
        response.raise_for_status()
        result = response.json()
        if not isinstance(result, dict):
            raise ValueError("API response must be a JSON object")
        return result


def _agent_version() -> str:
    from . import __version__

    return __version__
