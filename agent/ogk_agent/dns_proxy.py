from __future__ import annotations

import asyncio
import ipaddress
import logging
import secrets
import struct
from dataclasses import dataclass
from typing import Callable

from dnslib import A, QTYPE, RCODE, RR, DNSRecord
from publicsuffix2 import get_sld

from .policy import VerifiedPolicy, domain_action

logger = logging.getLogger(__name__)

SAFESEARCH_IPV4 = {
    "google.com": "216.239.38.120",
    "www.google.com": "216.239.38.120",
    "bing.com": "204.79.197.220",
    "www.bing.com": "204.79.197.220",
}


@dataclass
class PendingQuery:
    client: tuple[str, int]
    original_id: int
    timeout: asyncio.TimerHandle


class DNSProxy(asyncio.DatagramProtocol):
    def __init__(
        self,
        policy_provider: Callable[[], VerifiedPolicy | None],
        on_query: Callable[[str, str], None],
        *,
        upstream: tuple[str, int],
    ):
        self.policy_provider = policy_provider
        self.on_query = on_query
        try:
            ipaddress.ip_address(upstream[0])
        except ValueError as exc:
            raise ValueError("DNS upstream must be an IP address") from exc
        self.upstream = upstream
        self.transport: asyncio.DatagramTransport | None = None
        self.tcp_server: asyncio.Server | None = None
        self._loop: asyncio.AbstractEventLoop | None = None
        self._pending: dict[int, PendingQuery] = {}

    def connection_made(self, transport) -> None:
        self.transport = transport
        self._loop = asyncio.get_running_loop()

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        if self.transport is None:
            return
        if (addr[0], addr[1]) == self.upstream:
            self._handle_upstream_response(data)
            return
        self._handle_client_query(data, addr)

    def error_received(self, exc: Exception) -> None:
        logger.warning("DNS proxy transport error: %s", exc)

    def connection_lost(self, exc: Exception | None) -> None:
        self.transport = None
        if exc:
            logger.error("DNS proxy socket closed unexpectedly: %s", exc)

    def _handle_client_query(self, data: bytes, addr: tuple[str, int]) -> None:
        try:
            response = self._filtered_response(data)
            if response is not None:
                self._send(response, addr)
                return
            self._forward(data, addr)
        except Exception as exc:
            logger.warning("Rejected malformed DNS request: %s", exc)

    def _filtered_response(self, data: bytes) -> bytes | None:
        request = DNSRecord.parse(data)
        if not request.questions:
            return None
        qname = str(request.q.qname).rstrip(".").lower()
        qtype = request.q.qtype
        policy = self.policy_provider()
        if policy is None:
            return None

        subject = _registrable_domain(qname)
        try:
            action = domain_action(policy, qname)
        except ValueError:
            action = policy.payload["domains"]["default_action"]
        self.on_query(subject, action)
        if action == "block":
            response = request.reply()
            response.header.rcode = RCODE.NXDOMAIN
            return response.pack()
        if (
            policy.payload["domains"]["safesearch"]
            and request.q.qclass == 1
            and qtype in {QTYPE.A, QTYPE.AAAA}
        ):
            forced_ip = SAFESEARCH_IPV4.get(qname)
            if forced_ip:
                response = request.reply()
                if qtype == QTYPE.A:
                    response.add_answer(
                        RR(request.q.qname, QTYPE.A, rclass=1, ttl=60, rdata=A(forced_ip))
                    )
                return response.pack()
        return None

    async def handle_tcp_client(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        try:
            while True:
                header = await reader.readexactly(2)
                length = struct.unpack("!H", header)[0]
                if length < 12:
                    return
                request = await reader.readexactly(length)
                response = self._filtered_response(request)
                if response is None:
                    response = await asyncio.wait_for(self._forward_tcp(request), timeout=4)
                writer.write(struct.pack("!H", len(response)) + response)
                await writer.drain()
        except (asyncio.IncompleteReadError, asyncio.TimeoutError, OSError):
            return
        except Exception:
            logger.exception("DNS-over-TCP request failed")
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                logger.debug("DNS-over-TCP connection closed with an I/O error")

    async def _forward_tcp(self, request: bytes) -> bytes:
        reader, writer = await asyncio.open_connection(*self.upstream)
        try:
            writer.write(struct.pack("!H", len(request)) + request)
            await writer.drain()
            length = struct.unpack("!H", await reader.readexactly(2))[0]
            return await reader.readexactly(length)
        finally:
            writer.close()
            await writer.wait_closed()

    def _forward(self, data: bytes, client: tuple[str, int]) -> None:
        if len(data) < 12 or self.transport is None or self._loop is None:
            return
        for _ in range(32):
            upstream_id = secrets.randbelow(65536)
            if upstream_id not in self._pending:
                break
        else:
            return

        original_id = struct.unpack("!H", data[:2])[0]
        rewritten = struct.pack("!H", upstream_id) + data[2:]
        timeout = self._loop.call_later(3.0, self._expire_query, upstream_id)
        self._pending[upstream_id] = PendingQuery(client, original_id, timeout)
        self.transport.sendto(rewritten, self.upstream)

    def _handle_upstream_response(self, data: bytes) -> None:
        if len(data) < 2 or self.transport is None:
            return
        upstream_id = struct.unpack("!H", data[:2])[0]
        pending = self._pending.pop(upstream_id, None)
        if pending is None:
            return
        pending.timeout.cancel()
        self._send(struct.pack("!H", pending.original_id) + data[2:], pending.client)

    def _expire_query(self, upstream_id: int) -> None:
        pending = self._pending.pop(upstream_id, None)
        if pending is None:
            return
        response = struct.pack("!HHHHHH", pending.original_id, 0x8182, 0, 0, 0, 0)
        self._send(response, pending.client)

    def _send(self, data: bytes, addr: tuple[str, int]) -> None:
        if self.transport is not None:
            self.transport.sendto(data, addr)


def _registrable_domain(domain: str) -> str:
    try:
        registrable = get_sld(domain, strict=False)
    except Exception:
        return domain
    if registrable and "." in registrable:
        return registrable
    labels = domain.split(".")
    if len(labels) > 1:
        return ".".join(labels[-2:])
    return registrable or domain


async def start_dns_proxy(
    policy_provider: Callable[[], VerifiedPolicy | None],
    on_query: Callable[[str, str], None],
    *,
    upstream: tuple[str, int],
    host: str = "127.0.0.1",
    port: int = 53,
) -> tuple[asyncio.DatagramTransport, DNSProxy]:
    loop = asyncio.get_running_loop()
    transport, protocol = await loop.create_datagram_endpoint(
        lambda: DNSProxy(policy_provider, on_query, upstream=upstream),
        local_addr=(host, port),
    )
    try:
        protocol.tcp_server = await asyncio.start_server(protocol.handle_tcp_client, host=host, port=port)
    except Exception:
        transport.close()
        raise
    return transport, protocol
