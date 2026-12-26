# server/routers/sync.py
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, Header, Request, WebSocket, WebSocketDisconnect, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

import auth
import models
from database import SessionLocal, get_db
from deps import format_utc, get_current_device, get_current_parent, get_owned_device
from errors import APIError
from ws_manager import ws_manager

router = APIRouter(prefix="/api/v1", tags=["Sync, Events & Commands"])

MAX_BATCH_BYTES = 256 * 1024  # 256 KB
MAX_BATCH_EVENTS = 100


class HeartbeatRequest(BaseModel):
    agent_version: str = "0.1.0"
    policy_version: int = 0
    status: models.DeviceStatus = models.DeviceStatus.ONLINE
    quota_used_sec: int = Field(default=0, ge=0)
    client_time: datetime


class CommandCreateRequest(BaseModel):
    type: models.CommandType
    parameters: Dict[str, Any] = Field(default_factory=dict)


class CommandAckRequest(BaseModel):
    status: str  # {applied, rejected, expired, failed}
    applied_at: Optional[datetime] = None


class EventItem(BaseModel):
    ts: datetime
    device_id: str
    child_id: str
    type: models.EventType
    subject: str = Field(..., min_length=1, max_length=255)
    duration_sec: int = Field(default=0, ge=0)
    policy_id: Optional[str] = None


class EventBatchRequest(BaseModel):
    events: List[EventItem]


def _serialize_command(cmd: models.Command) -> dict:
    return {
        "command_id": cmd.command_id,
        "type": cmd.type.value,
        "issued_at": format_utc(cmd.issued_at),
        "expires_at": format_utc(cmd.expires_at),
        "parameters": cmd.parameters,
    }


@router.post("/devices/heartbeat")
def device_heartbeat(
    body: HeartbeatRequest,
    device: models.Device = Depends(get_current_device),
    db: Session = Depends(get_db),
):
    now = datetime.now(timezone.utc)
    device.agent_version = body.agent_version
    device.current_policy_version = body.policy_version
    device.status = body.status
    device.quota_used_sec = body.quota_used_sec
    device.last_heartbeat_at = now
    device.last_client_time = body.client_time

    latest_policy = (
        db.query(models.Policy)
        .filter(models.Policy.child_id == device.child_id, models.Policy.is_active == True)
        .order_by(models.Policy.version.desc())
        .first()
    )
    latest_version = latest_policy.version if latest_policy else 0

    pending_cmds = (
        db.query(models.Command)
        .filter(
            models.Command.device_id == device.id,
            models.Command.status.in_([models.CommandStatus.QUEUED, models.CommandStatus.DELIVERED]),
            models.Command.expires_at > now,
        )
        .all()
    )
    for c in pending_cmds:
        c.status = models.CommandStatus.DELIVERED
    db.commit()

    return {
        "server_time": format_utc(now),
        "policy_version": latest_version,
        "commands": [_serialize_command(c) for c in pending_cmds],
    }


@router.get("/devices/policy")
def get_device_policy(
    device: models.Device = Depends(get_current_device),
    db: Session = Depends(get_db),
):
    policy = (
        db.query(models.Policy)
        .filter(models.Policy.child_id == device.child_id, models.Policy.is_active == True)
        .order_by(models.Policy.version.desc())
        .first()
    )
    if not policy:
        raise APIError(404, "RESOURCE_NOT_FOUND", "Chưa có chính sách cho thiết bị này.")

    return {
        "policy_id": policy.policy_id,
        "version": policy.version,
        "issued_at": format_utc(policy.issued_at),
        "expires_at": format_utc(policy.expires_at),
        "payload": policy.payload,
        "signature": policy.signature,
    }


@router.post("/parent/devices/{device_id}/commands", status_code=status.HTTP_202_ACCEPTED, dependencies=[Depends(auth.verify_csrf)])
async def create_device_command(
    device_id: str,
    body: CommandCreateRequest,
    request: Request,
    parent: models.User = Depends(get_current_parent),
    db: Session = Depends(get_db),
):
    device = get_owned_device(device_id, parent, db)

    if body.type == models.CommandType.GRANT_TIME:
        minutes = body.parameters.get("minutes")
        if not isinstance(minutes, int) or not (1 <= minutes <= 60):
            raise APIError(400, "VALIDATION_ERROR", "parameters.minutes phải từ 1 đến 60.")

    now = datetime.now(timezone.utc)
    expires_at = now + timedelta(minutes=5)
    cmd = models.Command(
        device_id=device.id,
        type=body.type,
        parameters=body.parameters,
        status=models.CommandStatus.QUEUED,
        issued_by_id=parent.id,
        issued_at=now,
        expires_at=expires_at,
    )
    db.add(cmd)
    db.add(
        models.AuditLog(
            actor_id=parent.id,
            actor_role=parent.role.value,
            child_id=device.child_id,
            action=f"COMMAND_{body.type.value.upper()}",
            ip_address=request.client.host if request.client else "unknown",
            new_value={"device_id": device.id, "parameters": body.parameters},
        )
    )
    db.commit()
    db.refresh(cmd)

    sent = await ws_manager.send_command(device.id, _serialize_command(cmd))
    if sent:
        cmd.status = models.CommandStatus.DELIVERED
        db.commit()

    return {
        "command_id": cmd.command_id,
        "status": "queued",
        "expires_at": format_utc(cmd.expires_at),
    }


@router.websocket("/devices/ws")
async def device_websocket_v1(websocket: WebSocket):
    """Agent xác thực bằng Authorization: Bearer <access_token> khi mở WSS."""
    auth_header = websocket.headers.get("authorization")
    if not auth_header or not auth_header.startswith("Bearer "):
        await websocket.close(code=1008)
        return

    token = auth_header.split(" ", 1)[1].strip()
    device_id = auth.verify_device_access_token(token)
    if not device_id:
        await websocket.close(code=1008)
        return

    await ws_manager.connect(device_id, websocket)
    try:
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        ws_manager.disconnect(device_id)
    except Exception:
        ws_manager.disconnect(device_id)


@router.post("/devices/commands/{command_id}/ack")
def ack_command(
    command_id: str,
    body: CommandAckRequest,
    device: models.Device = Depends(get_current_device),
    db: Session = Depends(get_db),
):
    valid_statuses = {"applied", "rejected", "expired", "failed"}
    if body.status not in valid_statuses:
        raise APIError(400, "VALIDATION_ERROR", f"status phải thuộc {valid_statuses}.")

    cmd = (
        db.query(models.Command)
        .filter(models.Command.command_id == command_id, models.Command.device_id == device.id)
        .first()
    )
    if not cmd:
        raise APIError(404, "RESOURCE_NOT_FOUND", "Không tìm thấy lệnh cho thiết bị này.")

    cmd.status = models.CommandStatus(body.status)
    cmd.applied_at = body.applied_at or datetime.now(timezone.utc)
    db.commit()
    return {"command_id": cmd.command_id, "status": cmd.status.value}


@router.post("/devices/events:batch", status_code=status.HTTP_202_ACCEPTED)
async def ingest_events_batch(
    request: Request,
    idempotency_key: Optional[str] = Header(default=None, alias="Idempotency-Key"),
    device: models.Device = Depends(get_current_device),
    db: Session = Depends(get_db),
):
    if not idempotency_key:
        raise APIError(400, "VALIDATION_ERROR", "Thiếu header Idempotency-Key.")

    # Kiểm tra trùng lặp lô sự kiện
    existing = (
        db.query(models.EventBatch)
        .filter(models.EventBatch.idempotency_key == idempotency_key)
        .first()
    )
    if existing:
        return existing.response_body

    # Kiểm tra giới hạn kích thước <= 256 KB
    raw_body = await request.body()
    if len(raw_body) > MAX_BATCH_BYTES:
        raise APIError(422, "EVENT_INVALID", "Kích thước lô sự kiện vượt quá 256 KB.")

    payload = await request.json()
    batch_req = EventBatchRequest(**payload)

    if len(batch_req.events) > MAX_BATCH_EVENTS:
        raise APIError(422, "EVENT_INVALID", "Số lượng sự kiện trong lô vượt quá 100.")

    batch = models.EventBatch(
        idempotency_key=idempotency_key,
        device_id=device.id,
        accepted_count=0,
        rejected_count=0,
        response_body={},
    )
    db.add(batch)
    db.flush()

    accepted = 0
    rejected = 0
    for ev in batch_req.events:
        # Không tin device_id / child_id do client gửi lên nếu lệch quyền sở hữu
        if ev.device_id != device.id or ev.child_id != device.child_id:
            rejected += 1
            continue
        # Chặn URL đầy đủ / query string / đường dẫn trong subject
        if "://" in ev.subject or "/" in ev.subject or "?" in ev.subject:
            rejected += 1
            continue

        db.add(
            models.Event(
                batch_id=batch.id,
                ts=ev.ts,
                device_id=device.id,
                child_id=device.child_id,
                type=ev.type,
                subject=ev.subject,
                duration_sec=ev.duration_sec,
                policy_id=ev.policy_id,
            )
        )
        accepted += 1

    response_body = {
        "batch_id": idempotency_key,
        "accepted": accepted,
        "rejected": rejected,
    }
    batch.accepted_count = accepted
    batch.rejected_count = rejected
    batch.response_body = response_body
    db.commit()
    return response_body