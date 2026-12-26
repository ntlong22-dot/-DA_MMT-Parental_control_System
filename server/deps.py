# server/deps.py
import hashlib
from typing import Optional

from fastapi import Depends, Header, Request
from sqlalchemy.orm import Session

import auth
import models
from database import get_db
from errors import APIError


def sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def format_utc(dt) -> Optional[str]:
    if dt is None:
        return None
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def get_current_parent(request: Request, db: Session = Depends(get_db)) -> models.User:
    """Lấy thông tin phụ huynh/admin từ Cookie session."""
    session = auth.get_current_session(request)
    user = db.query(models.User).filter(models.User.id == session["user_id"]).first()
    if not user:
        raise APIError(401, "AUTH_REQUIRED", "Tài khoản không tồn tại hoặc đã bị hủy.")
    return user


def get_current_device(
    authorization: Optional[str] = Header(default=None),
    db: Session = Depends(get_db),
) -> models.Device:
    """Xác thực Agent qua header 'Authorization: Bearer <device_access_token>'."""
    if not authorization or not authorization.startswith("Bearer "):
        raise APIError(401, "AUTH_REQUIRED", "Thiếu Bearer token của thiết bị.")

    token = authorization.split(" ", 1)[1].strip()
    device_id = auth.verify_device_access_token(token)
    if not device_id:
        raise APIError(401, "TOKEN_EXPIRED", "Access token không hợp lệ hoặc đã hết hạn.")

    device = db.query(models.Device).filter(models.Device.id == device_id).first()
    if not device:
        raise APIError(401, "AUTH_REQUIRED", "Thiết bị không tồn tại.")
    if device.is_revoked:
        raise APIError(401, "TOKEN_REVOKED", "Thiết bị đã bị thu hồi quyền truy cập.")
    return device


def get_owned_child(child_id: str, parent: models.User, db: Session) -> models.Child:
    """Kiểm tra quyền sở hữu trẻ ngay ở tầng truy vấn SQL (chống IDOR)."""
    query = db.query(models.Child).filter(models.Child.id == child_id)
    if parent.role != models.UserRole.ADMIN:
        query = query.filter(models.Child.parent_id == parent.id)
    child = query.first()
    if not child:
        raise APIError(404, "RESOURCE_NOT_FOUND", "Không tìm thấy hồ sơ trẻ hoặc bạn không có quyền.")
    return child


def get_owned_device(device_id: str, parent: models.User, db: Session) -> models.Device:
    """Kiểm tra quyền sở hữu thiết bị ngay ở tầng truy vấn SQL (chống IDOR)."""
    query = db.query(models.Device).join(models.Child).filter(models.Device.id == device_id)
    if parent.role != models.UserRole.ADMIN:
        query = query.filter(models.Child.parent_id == parent.id)
    device = query.first()
    if not device:
        raise APIError(404, "RESOURCE_NOT_FOUND", "Không tìm thấy thiết bị hoặc bạn không có quyền.")
    return device