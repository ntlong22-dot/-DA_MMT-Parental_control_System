from uuid import uuid4

from dnslib import DNSRecord, RCODE

from ogk_agent.dns_proxy import DNSProxy
from ogk_agent.policy import VerifiedPolicy


class FakeTransport:
    def __init__(self):
        self.sent = []

    def sendto(self, data, address):
        self.sent.append((data, address))


def _policy():
    return VerifiedPolicy(
        policy_id=str(uuid4()),
        version=1,
        issued_at="2026-12-01T00:00:00Z",
        expires_at="2027-01-01T00:00:00Z",
        payload={
            "domains": {
                "default_action": "allow",
                "rules": [
                    {"domain": "blocked.test", "include_subdomains": True, "action": "block"}
                ],
                "safesearch": True,
            }
        },
    )


def test_blocked_domain_returns_nxdomain_and_logs_only_registered_domain():
    queries = []
    proxy = DNSProxy(lambda: _policy(), lambda *item: queries.append(item), upstream=("192.0.2.1", 53))
    proxy.transport = FakeTransport()
    request = DNSRecord.question("video.blocked.test")

    proxy.datagram_received(request.pack(), ("127.0.0.1", 53000))

    response_data, client = proxy.transport.sent[0]
    response = DNSRecord.parse(response_data)
    assert client == ("127.0.0.1", 53000)
    assert response.header.rcode == RCODE.NXDOMAIN
    assert queries == [("blocked.test", "block")]


def test_safesearch_maps_search_a_and_returns_no_aaaa():
    proxy = DNSProxy(lambda: _policy(), lambda *_: None, upstream=("192.0.2.1", 53))
    proxy.transport = FakeTransport()
    client = ("127.0.0.1", 53000)

    proxy.datagram_received(DNSRecord.question("www.google.com", "A").pack(), client)
    ipv4_response = DNSRecord.parse(proxy.transport.sent[-1][0])
    assert str(ipv4_response.rr[0].rdata) == "216.239.38.120"

    proxy.datagram_received(DNSRecord.question("www.google.com", "AAAA").pack(), client)
    ipv6_response = DNSRecord.parse(proxy.transport.sent[-1][0])
    assert ipv6_response.header.rcode == RCODE.NOERROR
    assert ipv6_response.rr == []


def test_dns_proxy_requires_numeric_upstream():
    try:
        DNSProxy(lambda: None, lambda *_: None, upstream=("resolver.example", 53))
    except ValueError as exc:
        assert "IP address" in str(exc)
    else:
        raise AssertionError("hostname DNS upstream was accepted")
