from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import logging
import ssl
from datetime import datetime, timezone
from typing import Callable

from websockets.asyncio.client import connect

from .coordinator import AgentCoordinator

logger = logging.getLogger(__name__)


async def run_command_socket(
    coordinator: AgentCoordinator,
    command_handler: Callable[[dict], str],
    stop_requested: Callable[[], bool],
) -> None:
    retry_seconds = 1
    api = coordinator.api
    ssl_context = ssl.create_default_context(cafile=api.ca_bundle)
    base = api.base_url
    uri = str(base.copy_with(scheme="wss").join("devices/ws"))

    while not stop_requested():
        token = api.access_token
        if not token:
            await asyncio.sleep(1)
            continue
        try:
            async with connect(
                uri,
                additional_headers={"Authorization": f"Bearer {token}"},
                ssl=ssl_context,
                open_timeout=10,
                ping_interval=20,
                ping_timeout=20,
                max_size=64 * 1024,
            ) as socket:
                _verify_socket_certificate(socket, api.certificate_pins)
                retry_seconds = 1
                while not stop_requested():
                    try:
                        message = await asyncio.wait_for(socket.recv(), timeout=1)
                    except asyncio.TimeoutError:
                        continue
                    if not isinstance(message, str):
                        raise ValueError("WebSocket command must be a JSON text message")
                    command = json.loads(message)
                    if not isinstance(command, dict):
                        raise ValueError("WebSocket command must be a JSON object")
                    status = command_handler(command)
                    command_id = command.get("command_id")
                    if not isinstance(command_id, str):
                        raise ValueError("WebSocket command is missing command_id")
                    applied_at = datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
                    await asyncio.to_thread(
                        coordinator.acknowledge_command,
                        command_id,
                        status,
                        applied_at,
                    )
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            logger.warning("Command WebSocket disconnected; retrying: %s", exc)
            await asyncio.sleep(retry_seconds)
            retry_seconds = min(retry_seconds * 2, 30)


def _verify_socket_certificate(socket, pins: tuple[str, ...]) -> None:
    transport = getattr(socket, "transport", None)
    ssl_object = transport.get_extra_info("ssl_object") if transport else None
    certificate = ssl_object.getpeercert(binary_form=True) if ssl_object else None
    if not certificate:
        raise ssl.SSLError("could not inspect WebSocket server certificate")
    fingerprint = hashlib.sha256(certificate).hexdigest()
    if not any(hmac.compare_digest(fingerprint, pin) for pin in pins):
        raise ssl.SSLError("WebSocket server certificate pin mismatch")
