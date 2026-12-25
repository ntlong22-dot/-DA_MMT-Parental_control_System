import hashlib

import httpx
import pytest

from ogk_agent.client import AgentAPI, CertificatePinError


class FakeSSL:
    def getpeercert(self, binary_form=False):
        assert binary_form
        return b"lab-certificate"


class FakeStream:
    def get_extra_info(self, name):
        assert name == "ssl_object"
        return FakeSSL()


def _client(status=200):
    seen_requests = []

    def handler(request):
        seen_requests.append(request)
        return httpx.Response(
            status,
            json={"policy_version": 2, "commands": []},
            request=request,
            extensions={"network_stream": FakeStream()},
        )

    return httpx.Client(transport=httpx.MockTransport(handler)), seen_requests


def test_agent_api_uses_api_prefix_and_enforces_pin():
    pin = hashlib.sha256(b"lab-certificate").hexdigest()
    client, seen_requests = _client()
    api = AgentAPI("https://server.example/api/v1", certificate_pins=(pin,), client=client)
    api.set_access_token("opaque")

    response = api.heartbeat(
        status="online",
        policy_version=1,
        quota_used_sec=2,
        client_time="2026-11-22T09:30:00Z",
    )
    assert response["policy_version"] == 2
    assert seen_requests[0].url.path == "/api/v1/devices/heartbeat"
    assert seen_requests[0].headers["Authorization"] == "Bearer opaque"


def test_agent_api_rejects_disabled_tls_verification():
    with pytest.raises(ValueError, match="disabled"):
        AgentAPI(
            "https://server.example/api/v1",
            certificate_pins=("0" * 64,),
            verify=False,
        )


def test_agent_api_rejects_certificate_pin_mismatch():
    api = AgentAPI(
        "https://server.example/api/v1",
        certificate_pins=("0" * 64,),
        client=_client()[0],
    )
    api.set_access_token("opaque")
    with pytest.raises(CertificatePinError, match="pin mismatch"):
        api.get_policy()


def test_child_unlock_request_uses_empty_body_and_device_auth():
    pin = hashlib.sha256(b"lab-certificate").hexdigest()
    client, seen_requests = _client()
    api = AgentAPI("https://server.example/api/v1", certificate_pins=(pin,), client=client)
    api.set_access_token("opaque")

    api.request_unlock()

    assert seen_requests[0].url.path == "/api/v1/devices/unlock-requests"
    assert seen_requests[0].content == b"{}"
    assert seen_requests[0].headers["Authorization"] == "Bearer opaque"
