# server/routers/enroll.py
from datetime import datetime, timedelta, timezone
import secrets
import string

from fastapi import APIRouter, Depends, Request, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

import auth
import models
from crypto_ed25519 import sign_policy_ed25519
from database import get_db
from deps import format_utc, get_current_parent, get_owned_child, sha256_hex
from errors import APIError

router = APIRouter(prefix="/api/v1", tags=["Enrollment & Auth"])

PAIRING_ALPHABET = string.ascii_uppercase + string.digits


class PairingCodeCreate(BaseModel):
    child_id: str


class EnrollRequest(BaseModel):
    pairing_code: str = Field(..., min_length=8, max_length=8)
    install_id: str = Field(..., min_length=8, max_length=64)
    agent_version: str = Field(default="0.1.0", max_length=32)


class RefreshRequest(BaseModel):
    refresh_token: str = Field(..., min_length=16)


def _ensure_default_policy(db: Session, child_id: str) -> models.Policy:
    """Lấy policy active hiện tại của trẻ; nếu chưa có thì tự tạo Policy v1 mặc định đã ký Ed25519."""
    policy = (
        db.query(models.Policy)
        .filter(models.Policy.child_id == child_id, models.Policy.is_active == True)
        .order_by(models.Policy.version.desc())
        .first()
    )
    if policy:
        return policy

    now = datetime.now(timezone.utc)
    expires = now + timedelta(days=7)
    policy_id = models.new_uuid()
    payload = {
        "timezone": "Asia/Ho_Chi_Minh",
        "daily_quota_sec": {"weekday": 5400, "weekend": 5400},
        "weekly_schedule": {
            "resolution_minutes": 30,
            "days": ["1" * 48 for _ in range(7)],
        },
        "applications": {"mode": "block_list", "rules": []},
        "domains": {"default_action": "allow", "rules": [], "safesearch": True},
    }
    sig = sign_policy_ed25519(policy_id, 1, format_utc(now), format_utc(expires), payload)
    policy = models.Policy(
        policy_id=policy_id,
        child_id=child_id,
        version=1,
        issued_at=now,
        expires_at=expires,
        payload=payload,
        signature=sig,
        is_active=True,
    )
    db.add(policy)
    db.commit()
    db.refresh(policy)
    return policy


@router.post("/parent/pairing-codes", status_code=status.HTTP_201_CREATED, dependencies=[Depends(auth.verify_csrf)])
def create_pairing_code(
    body: PairingCodeCreate,
    request: Request,
    parent: models.User = Depends(get_current_parent),
    db: Session = Depends(get_db),
):
    child = get_owned_child(body.child_id, parent, db)
    plain_code = "".join(secrets.choice(PAIRING_ALPHABET) for _ in range(8))
    expires_at = datetime.now(timezone.utc) + timedelta(minutes=10)

    pc = models.PairingCode(
        code_hash=sha256_hex(plain_code),
        parent_id=parent.id,
        child_id=child.id,
        expires_at=expires_at,
        is_used=False,
    )
    db.add(pc)
    db.add(
        models.AuditLog(
            actor_id=parent.id,
            actor_role=parent.role.value,
            child_id=child.id,
            action="PAIRING_CODE_CREATED",
            ip_address=request.client.host if request.client else "unknown",
            new_value={"expires_at": format_utc(expires_at)},
        )
    )
    db.commit()

    return {
        "pairing_code": plain_code,
        "expires_at": format_utc(expires_at),
    }


@router.post("/devices/enroll", status_code=status.HTTP_201_CREATED)
def enroll_device(
    body: EnrollRequest,
    db: Session = Depends(get_db),
):
    code_hash = sha256_hex(body.pairing_code.strip().upper())
    pc = db.query(models.PairingCode).filter(models.PairingCode.code_hash == code_hash).first()

    if not pc:
        raise APIError(404, "RESOURCE_NOT_FOUND", "Mã ghép đôi không hợp lệ.")
    if pc.is_used:
        raise APIError(409, "PAIRING_CODE_USED", "Mã ghép đôi đã được sử dụng.")

    now = datetime.now(timezone.utc)
    exp = pc.expires_at if pc.expires_at.tzinfo else pc.expires_at.replace(tzinfo=timezone.utc)
    if now > exp:
        raise APIError(410, "PAIRING_CODE_EXPIRED", "Mã ghép đôi đã hết hạn (quá 10 phút).")

    # Đánh dấu mã đã dùng (1 lần duy nhất)
    pc.is_used = True
    pc.used_at = now

    # Tìm hoặc tạo thiết bị theo install_id (UUID ngẫu nhiên, không lấy MAC/serial)
    device = db.query(models.Device).filter(models.Device.install_id == body.install_id).first()
    if device:
        device.child_id = pc.child_id
        device.agent_version = body.agent_version
        device.is_revoked = False
        device.revoked_at = None
    else:
        device = models.Device(
            id=models.new_uuid(),
            child_id=pc.child_id,
            name="Máy tính của trẻ",
            install_id=body.install_id,
            agent_version=body.agent_version,
        )
        db.add(device)
        db.flush()

    tokens = auth.generate_device_tokens(device.id)
    device.refresh_token_hash = sha256_hex(tokens["refresh_token"])
    db.commit()
    db.refresh(device)

    policy = _ensure_default_policy(db, pc.child_id)
    access_expires_at = now + timedelta(seconds=tokens["expires_in"])

    return {
        "device_id": device.id,
        "child_id": device.child_id,
        "access_token": tokens["access_token"],
        "access_expires_at": format_utc(access_expires_at),
        "refresh_token": tokens["refresh_token"],
        "server_time": format_utc(now),
        "policy": {
            "policy_id": policy.policy_id,
            "version": policy.version,
            "issued_at": format_utc(policy.issued_at),
            "expires_at": format_utc(policy.expires_at),
            "payload": policy.payload,
            "signature": policy.signature,
        },
    }


@router.post("/devices/token/refresh")
def refresh_device_token(
    body: RefreshRequest,
    db: Session = Depends(get_db),
):
    token_hash = sha256_hex(body.refresh_token)
    device = db.query(models.Device).filter(models.Device.refresh_token_hash == token_hash).first()

    if not device:
        raise APIError(401, "TOKEN_REVOKED", "Refresh token không hợp lệ hoặc đã bị xoay vòng.")
    if device.is_revoked:
        raise APIError(401, "TOKEN_REVOKED", "Thiết bị đã bị thu hồi.")

    now = datetime.now(timezone.utc)
    new_tokens = auth.generate_device_tokens(device.id)
    # Xoay vòng (rotate): refresh token cũ bị ghi đè và không dùng lại được
    device.refresh_token_hash = sha256_hex(new_tokens["refresh_token"])
    db.commit()

    return {
        "access_token": new_tokens["access_token"],
        "access_expires_at": format_utc(now + timedelta(seconds=new_tokens["expires_in"])),
        "refresh_token": new_tokens["refresh_token"],
        "server_time": format_utc(now),
    }