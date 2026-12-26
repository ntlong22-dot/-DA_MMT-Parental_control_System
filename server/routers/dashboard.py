# server/routers/dashboard.py
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import List

from fastapi import APIRouter, Depends, Form, Request, Response
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel
from sqlalchemy.orm import Session

import auth
import models
from crypto_ed25519 import sign_policy_ed25519
from database import get_db
from deps import format_utc, get_current_parent, get_owned_child
from errors import APIError

router = APIRouter(tags=["Dashboard UI"])

# Trỏ ra thư mục /dashboard ở gốc repo (ngang hàng với /server)
TEMPLATES_DIR = Path(__file__).resolve().parent.parent.parent / "dashboard"
templates = Jinja2Templates(directory=str(TEMPLATES_DIR))


class PolicyUpdateRequest(BaseModel):
    weekday_quota_min: int
    weekend_quota_min: int
    schedule_days: List[str]  # 7 chuỗi 48 ký tự '0'/'1'
    blocked_domains: List[str]
    safesearch: bool = True


@router.get("/login", response_class=HTMLResponse)
def login_page(request: Request):
    return templates.TemplateResponse(
        request=request,
        name="login.html",
        context={"error": None},
    )


@router.post("/login", response_class=HTMLResponse)
def login_submit(
    request: Request,
    response: Response,
    email: str = Form(...),
    password: str = Form(...),
    db: Session = Depends(get_db),
):
    try:
        user = auth.authenticate_user(db, email=email.strip(), password=password)
    except Exception as exc:
        detail = getattr(exc, "detail", "Đăng nhập thất bại.")
        return templates.TemplateResponse(
            request=request,
            name="login.html",
            context={"error": detail},
            status_code=401,
        )

    redirect = RedirectResponse(url="/", status_code=303)
    auth.create_session(redirect, user)
    return redirect


@router.post("/logout")
def logout(request: Request):
    redirect = RedirectResponse(url="/login", status_code=303)
    auth.destroy_session(request, redirect)
    return redirect


@router.get("/", response_class=HTMLResponse)
def dashboard_home(request: Request, db: Session = Depends(get_db)):
    try:
        session = auth.get_current_session(request)
    except Exception:
        return RedirectResponse(url="/login", status_code=303)

    user = db.query(models.User).filter(models.User.id == session["user_id"]).first()
    if not user:
        return RedirectResponse(url="/login", status_code=303)

    children = db.query(models.Child).filter(models.Child.parent_id == user.id).all()
    selected_child = children[0] if children else None

    devices = []
    latest_policy = None
    unlock_requests = []
    audit_logs = []

    if selected_child:
        devices = db.query(models.Device).filter(models.Device.child_id == selected_child.id).all()
        latest_policy = (
            db.query(models.Policy)
            .filter(models.Policy.child_id == selected_child.id, models.Policy.is_active == True)
            .order_by(models.Policy.version.desc())
            .first()
        )
        unlock_requests = (
            db.query(models.UnlockRequest)
            .filter(models.UnlockRequest.child_id == selected_child.id)
            .order_by(models.UnlockRequest.created_at.desc())
            .limit(20)
            .all()
        )
        audit_logs = (
            db.query(models.AuditLog)
            .filter(models.AuditLog.child_id == selected_child.id)
            .order_by(models.AuditLog.created_at.desc())
            .limit(20)
            .all()
        )

    today_str = datetime.now(timezone.utc).strftime("%Y-%m-%d")

    return templates.TemplateResponse(
        request=request,
        name="dashboard.html",
        context={
            "user": user,
            "csrf_token": session["csrf_token"],
            "children": children,
            "child": selected_child,
            "devices": devices,
            "policy": latest_policy,
            "unlock_requests": unlock_requests,
            "audit_logs": audit_logs,
            "today_str": today_str,
        },
    )


@router.put("/api/v1/parent/children/{child_id}/policy", dependencies=[Depends(auth.verify_csrf)])
def update_child_policy(
    child_id: str,
    body: PolicyUpdateRequest,
    request: Request,
    parent: models.User = Depends(get_current_parent),
    db: Session = Depends(get_db),
):
    child = get_owned_child(child_id, parent, db)
    if len(body.schedule_days) != 7 or any(len(d) != 48 for d in body.schedule_days):
        raise APIError(400, "VALIDATION_ERROR", "Lịch tuần phải gồm đúng 7 chuỗi 48 ký tự '0'/'1'.")

    old_policy = (
        db.query(models.Policy)
        .filter(models.Policy.child_id == child.id, models.Policy.is_active == True)
        .order_by(models.Policy.version.desc())
        .first()
    )
    new_version = (old_policy.version + 1) if old_policy else 1
    if old_policy:
        old_policy.is_active = False

    now = datetime.now(timezone.utc)
    expires = now + timedelta(days=7)
    policy_id = models.new_uuid()

    domain_rules = [
        {"domain": d.strip().lower(), "include_subdomains": True, "action": "block"}
        for d in body.blocked_domains
        if d.strip()
    ]

    payload = {
        "timezone": "Asia/Ho_Chi_Minh",
        "daily_quota_sec": {
            "weekday": max(60, body.weekday_quota_min * 60),
            "weekend": max(60, body.weekend_quota_min * 60),
        },
        "weekly_schedule": {
            "resolution_minutes": 30,
            "days": body.schedule_days,
        },
        "applications": (
            old_policy.payload.get("applications", {"mode": "block_list", "rules": []})
            if old_policy
            else {"mode": "block_list", "rules": []}
        ),
        "domains": {
            "default_action": "allow",
            "rules": domain_rules,
            "safesearch": body.safesearch,
        },
    }

    sig = sign_policy_ed25519(
        policy_id=policy_id,
        version=new_version,
        issued_at=format_utc(now),
        expires_at=format_utc(expires),
        payload=payload,
    )

    new_policy = models.Policy(
        policy_id=policy_id,
        child_id=child.id,
        version=new_version,
        issued_at=now,
        expires_at=expires,
        payload=payload,
        signature=sig,
        is_active=True,
    )
    db.add(new_policy)
    db.add(
        models.AuditLog(
            actor_id=parent.id,
            actor_role=parent.role.value,
            child_id=child.id,
            action="POLICY_UPDATED",
            ip_address=request.client.host if request.client else "unknown",
            old_value={"version": old_policy.version if old_policy else 0},
            new_value={
                "version": new_version,
                "weekday_quota_min": body.weekday_quota_min,
                "weekend_quota_min": body.weekend_quota_min,
                "blocked_domains": len(domain_rules),
            },
        )
    )
    db.commit()
    return {"policy_id": policy_id, "version": new_version}