# server/routers/reports.py
from datetime import datetime, timedelta, timezone
from typing import Optional

from fastapi import APIRouter, Depends, Query, Request, status
from pydantic import BaseModel, Field
from sqlalchemy import func
from sqlalchemy.orm import Session

import auth
import models
from database import get_db
from deps import format_utc, get_current_device, get_current_parent, get_owned_child
from errors import APIError
from ws_manager import ws_manager

router = APIRouter(prefix="/api/v1", tags=["Reports, Audit & Transparency"])


class UnlockRequestCreate(BaseModel):
    requested_minutes: int = Field(default=15, ge=1, le=60)
    reason: Optional[str] = Field(default=None, max_length=255)


class UnlockDecisionRequest(BaseModel):
    decision: str  # "approved" hoặc "denied"
    grant_minutes: Optional[int] = Field(default=15, ge=1, le=60)


def _aggregate_events(db: Session, child_id: str, start_dt: datetime, end_dt: datetime) -> dict:
    base_q = db.query(models.Event).filter(
        models.Event.child_id == child_id,
        models.Event.ts >= start_dt,
        models.Event.ts < end_dt,
    )
    total_duration_sec = (
        db.query(func.coalesce(func.sum(models.Event.duration_sec), 0))
        .filter(
            models.Event.child_id == child_id,
            models.Event.ts >= start_dt,
            models.Event.ts < end_dt,
        )
        .scalar()
    )
    blocked_count = base_q.filter(
        models.Event.type.in_([models.EventType.BLOCKED_APP, models.EventType.BLOCKED_DOMAIN])
    ).count()

    top_apps = (
        db.query(models.Event.subject, func.sum(models.Event.duration_sec).label("sec"))
        .filter(
            models.Event.child_id == child_id,
            models.Event.ts >= start_dt,
            models.Event.ts < end_dt,
            models.Event.type.in_([models.EventType.APP_START, models.EventType.APP_STOP]),
        )
        .group_by(models.Event.subject)
        .order_by(func.sum(models.Event.duration_sec).desc())
        .limit(10)
        .all()
    )
    top_domains = (
        db.query(models.Event.subject, func.count(models.Event.id).label("hits"))
        .filter(
            models.Event.child_id == child_id,
            models.Event.ts >= start_dt,
            models.Event.ts < end_dt,
            models.Event.type.in_([models.EventType.DOMAIN_QUERY, models.EventType.BLOCKED_DOMAIN]),
        )
        .group_by(models.Event.subject)
        .order_by(func.count(models.Event.id).desc())
        .limit(10)
        .all()
    )
    return {
        "total_duration_sec": int(total_duration_sec or 0),
        "blocked_count": blocked_count,
        "top_apps": [{"subject": a[0], "duration_sec": int(a[1] or 0)} for a in top_apps],
        "top_domains": [{"subject": d[0], "count": int(d[1] or 0)} for d in top_domains],
    }


@router.post("/devices/unlock-requests", status_code=status.HTTP_201_CREATED)
def create_unlock_request(
    body: UnlockRequestCreate,
    device: models.Device = Depends(get_current_device),
    db: Session = Depends(get_db),
):
    req = models.UnlockRequest(
        child_id=device.child_id,
        device_id=device.id,
        requested_minutes=body.requested_minutes,
        reason=body.reason,
        status=models.RequestStatus.PENDING,
    )
    db.add(req)
    db.commit()
    db.refresh(req)
    return {
        "request_id": req.id,
        "status": req.status.value,
        "created_at": format_utc(req.created_at),
    }


@router.get("/parent/children/{child_id}/reports/daily")
def get_daily_report(
    child_id: str,
    date: str = Query(..., description="Định dạng YYYY-MM-DD"),
    parent: models.User = Depends(get_current_parent),
    db: Session = Depends(get_db),
):
    get_owned_child(child_id, parent, db)
    start_dt = datetime.strptime(date, "%Y-%m-%d").replace(tzinfo=timezone.utc)
    end_dt = start_dt + timedelta(days=1)
    data = _aggregate_events(db, child_id, start_dt, end_dt)
    return {"child_id": child_id, "date": date, **data}


@router.get("/parent/children/{child_id}/reports/weekly")
def get_weekly_report(
    child_id: str,
    week_start: str = Query(..., description="Định dạng YYYY-MM-DD"),
    parent: models.User = Depends(get_current_parent),
    db: Session = Depends(get_db),
):
    get_owned_child(child_id, parent, db)
    start_dt = datetime.strptime(week_start, "%Y-%m-%d").replace(tzinfo=timezone.utc)
    end_dt = start_dt + timedelta(days=7)
    data = _aggregate_events(db, child_id, start_dt, end_dt)
    return {"child_id": child_id, "week_start": week_start, **data}


@router.get("/parent/children/{child_id}/unlock-requests")
def list_unlock_requests(
    child_id: str,
    parent: models.User = Depends(get_current_parent),
    db: Session = Depends(get_db),
):
    get_owned_child(child_id, parent, db)
    rows = (
        db.query(models.UnlockRequest)
        .filter(models.UnlockRequest.child_id == child_id)
        .order_by(models.UnlockRequest.created_at.desc())
        .all()
    )
    return {
        "items": [
            {
                "id": r.id,
                "device_id": r.device_id,
                "requested_minutes": r.requested_minutes,
                "reason": r.reason,
                "status": r.status.value,
                "created_at": format_utc(r.created_at),
            }
            for r in rows
        ]
    }


@router.post("/parent/unlock-requests/{request_id}/decision", dependencies=[Depends(auth.verify_csrf)])
async def decide_unlock_request(
    request_id: str,
    body: UnlockDecisionRequest,
    request: Request,
    parent: models.User = Depends(get_current_parent),
    db: Session = Depends(get_db),
):
    req = (
        db.query(models.UnlockRequest)
        .join(models.Child)
        .filter(models.UnlockRequest.id == request_id, models.Child.parent_id == parent.id)
        .first()
    )
    if not req:
        raise APIError(404, "RESOURCE_NOT_FOUND", "Không tìm thấy yêu cầu xin thêm giờ.")
    if body.decision not in ("approved", "denied"):
        raise APIError(400, "VALIDATION_ERROR", "decision phải là 'approved' hoặc 'denied'.")

    now = datetime.now(timezone.utc)
    req.status = models.RequestStatus(body.decision)
    req.resolved_at = now

    if req.status == models.RequestStatus.APPROVED:
        cmd = models.Command(
            device_id=req.device_id,
            type=models.CommandType.GRANT_TIME,
            parameters={"minutes": body.grant_minutes or req.requested_minutes},
            status=models.CommandStatus.QUEUED,
            issued_by_id=parent.id,
            issued_at=now,
            expires_at=now + timedelta(minutes=5),
        )
        db.add(cmd)
        db.flush()
        await ws_manager.send_command(
            req.device_id,
            {
                "command_id": cmd.command_id,
                "type": cmd.type.value,
                "issued_at": format_utc(cmd.issued_at),
                "expires_at": format_utc(cmd.expires_at),
                "parameters": cmd.parameters,
            },
        )

    db.add(
        models.AuditLog(
            actor_id=parent.id,
            actor_role=parent.role.value,
            child_id=req.child_id,
            action=f"UNLOCK_REQUEST_{req.status.value.upper()}",
            ip_address=request.client.host if request.client else "unknown",
            new_value={"request_id": req.id, "minutes": body.grant_minutes},
        )
    )
    db.commit()
    return {"request_id": req.id, "status": req.status.value}


@router.get("/parent/audit")
def get_audit_logs(
    child_id: Optional[str] = Query(default=None),
    parent: models.User = Depends(get_current_parent),
    db: Session = Depends(get_db),
):
    query = db.query(models.AuditLog)
    if child_id:
        get_owned_child(child_id, parent, db)
        query = query.filter(models.AuditLog.child_id == child_id)
    else:
        owned_ids = [c.id for c in parent.children]
        query = query.filter(models.AuditLog.child_id.in_(owned_ids))

    logs = query.order_by(models.AuditLog.created_at.desc()).limit(100).all()
    return {
        "items": [
            {
                "id": l.id,
                "actor_role": l.actor_role,
                "child_id": l.child_id,
                "action": l.action,
                "ip_address": l.ip_address,
                "old_value": l.old_value,
                "new_value": l.new_value,
                "created_at": format_utc(l.created_at),
            }
            for l in logs
        ]
    }


@router.get("/child-view/children/{child_id}/today")
def child_view_today(
    child_id: str,
    user: models.User = Depends(get_current_parent),
    db: Session = Depends(get_db),
):
    """Màn hình minh bạch 'Hôm nay em đã dùng gì' cho trẻ."""
    child = get_owned_child(child_id, user, db)
    now = datetime.now(timezone.utc)
    start_dt = now.replace(hour=0, minute=0, second=0, microsecond=0)
    end_dt = start_dt + timedelta(days=1)
    data = _aggregate_events(db, child.id, start_dt, end_dt)
    return {"child_id": child.id, "child_name": child.name, "date": start_dt.strftime("%Y-%m-%d"), **data}


@router.delete("/parent/children/{child_id}/data", dependencies=[Depends(auth.verify_csrf)])
def delete_child_data(
    child_id: str,
    request: Request,
    parent: models.User = Depends(get_current_parent),
    db: Session = Depends(get_db),
):
    """
    Xóa toàn bộ dữ liệu của trẻ trên server, thu hồi token/thiết bị liên quan
    và xếp hàng lệnh wipe_cache cho agent khi kết nối lại.
    """
    child = get_owned_child(child_id, parent, db)
    now = datetime.now(timezone.utc)

    deleted_events = db.query(models.Event).filter(models.Event.child_id == child.id).delete()
    devices = db.query(models.Device).filter(models.Device.child_id == child.id).all()
    for d in devices:
        d.is_revoked = True
        d.revoked_at = now
        d.refresh_token_hash = None
        db.add(
            models.Command(
                device_id=d.id,
                type=models.CommandType.WIPE_CACHE,
                parameters={},
                status=models.CommandStatus.QUEUED,
                issued_by_id=parent.id,
                issued_at=now,
                expires_at=now + timedelta(days=30),
            )
        )

    db.add(
        models.AuditLog(
            actor_id=parent.id,
            actor_role=parent.role.value,
            child_id=child.id,
            action="CHILD_DATA_DELETED",
            ip_address=request.client.host if request.client else "unknown",
            new_value={"deleted_events": deleted_events, "revoked_devices": len(devices)},
        )
    )
    db.commit()

    return {
        "child_id": child.id,
        "server_events_deleted": deleted_events,
        "devices_revoked": len(devices),
        "agent_cache_wipe_status": "queued_for_next_connection",
    }