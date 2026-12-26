# server/auth.py
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import os
import secrets
from typing import Any, Dict, Optional

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from fastapi import HTTPException, Request, Response, status
import models
from sqlalchemy.orm import Session

SECRET_KEY = os.getenv("OGK_SECRET_KEY", secrets.token_hex(32))

SESSION_COOKIE_NAME = "ogk_session"
CSRF_COOKIE_NAME = "ogk_csrf"
CSRF_HEADER_NAME = "X-CSRF-Token"

SESSION_EXPIRE_HOURS = 12
ACCESS_TOKEN_EXPIRE_MINUTES = 15
MAX_FAILED_ATTEMPTS = 5
LOCKOUT_MINUTES = 15

ph = PasswordHasher()
_ACTIVE_SESSIONS: Dict[str, Dict[str, Any]] = {}


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def hash_password(password: str) -> str:
    return ph.hash(password)


def verify_password(plain_password: str, password_hash: str) -> bool:
    try:
        return ph.verify(password_hash, plain_password)
    except (VerifyMismatchError, Exception):
        return False


def authenticate_user(db: Session, email: str, password: str) -> models.User:
    user = db.query(models.User).filter(models.User.email == email).first()
    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Email hoặc mật khẩu không chính xác.",
        )

    now = utcnow()
    if user.locked_until is not None:
        locked_until = user.locked_until
        if locked_until.tzinfo is None:
            locked_until = locked_until.replace(tzinfo=timezone.utc)
        if now < locked_until:
            remaining = int((locked_until - now).total_seconds() // 60) + 1
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail=f"Tài khoản đang tạm khóa. Vui lòng thử lại sau {remaining} phút.",
            )
        user.locked_until = None
        user.failed_login_attempts = 0
        db.commit()

    if not verify_password(password, user.password_hash):
        user.failed_login_attempts += 1
        if user.failed_login_attempts >= MAX_FAILED_ATTEMPTS:
            user.locked_until = now + timedelta(minutes=LOCKOUT_MINUTES)
            db.commit()
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail=f"Nhập sai {MAX_FAILED_ATTEMPTS} lần. Tài khoản bị khóa {LOCKOUT_MINUTES} phút.",
            )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Email hoặc mật khẩu không chính xác.",
        )

    user.failed_login_attempts = 0
    user.locked_until = None
    db.commit()
    return user


def create_session(response: Response, user: models.User) -> str:
    session_id = secrets.token_urlsafe(32)
    csrf_token = secrets.token_urlsafe(32)
    _ACTIVE_SESSIONS[session_id] = {
        "user_id": user.id,
        "role": user.role.value,
        "csrf_token": csrf_token,
        "expires_at": utcnow() + timedelta(hours=SESSION_EXPIRE_HOURS),
    }
    max_age = SESSION_EXPIRE_HOURS * 3600
    response.set_cookie(
        key=SESSION_COOKIE_NAME, value=session_id, max_age=max_age,
        httponly=True, secure=True, samesite="lax",
    )
    response.set_cookie(
        key=CSRF_COOKIE_NAME, value=csrf_token, max_age=max_age,
        httponly=False, secure=True, samesite="lax",
    )
    return csrf_token


def destroy_session(request: Request, response: Response) -> None:
    session_id = request.cookies.get(SESSION_COOKIE_NAME)
    if session_id and session_id in _ACTIVE_SESSIONS:
        del _ACTIVE_SESSIONS[session_id]
    response.delete_cookie(SESSION_COOKIE_NAME)
    response.delete_cookie(CSRF_COOKIE_NAME)


def get_current_session(request: Request) -> Dict[str, Any]:
    session_id = request.cookies.get(SESSION_COOKIE_NAME)
    if not session_id or session_id not in _ACTIVE_SESSIONS:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Phiên đăng nhập không hợp lệ hoặc đã hết hạn.",
        )
    session = _ACTIVE_SESSIONS[session_id]
    if utcnow() > session["expires_at"]:
        del _ACTIVE_SESSIONS[session_id]
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Phiên đăng nhập đã hết hạn.",
        )
    return session


def verify_csrf(request: Request) -> None:
    if request.method in ("GET", "HEAD", "OPTIONS"):
        return
    session = get_current_session(request)
    header_token = request.headers.get(CSRF_HEADER_NAME)
    if not header_token or not hmac.compare_digest(header_token, session["csrf_token"]):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="CSRF token không hợp lệ hoặc bị thiếu.",
        )


def generate_device_tokens(device_id: str) -> Dict[str, Any]:
    now_ts = int(utcnow().timestamp())
    exp_ts = now_ts + (ACCESS_TOKEN_EXPIRE_MINUTES * 60)
    raw_payload = f"{device_id}.{exp_ts}.{secrets.token_hex(8)}"
    sig = hmac.new(
        SECRET_KEY.encode("utf-8"), raw_payload.encode("utf-8"), hashlib.sha256
    ).hexdigest()
    return {
        "access_token": f"{raw_payload}.{sig}",
        "refresh_token": secrets.token_urlsafe(48),
        "expires_in": ACCESS_TOKEN_EXPIRE_MINUTES * 60,
    }


def verify_device_access_token(token: str) -> Optional[str]:
    try:
        device_id, exp_str, nonce, provided_sig = token.split(".")
        raw_payload = f"{device_id}.{exp_str}.{nonce}"
        expected_sig = hmac.new(
            SECRET_KEY.encode("utf-8"), raw_payload.encode("utf-8"), hashlib.sha256
        ).hexdigest()
        if not hmac.compare_digest(expected_sig, provided_sig):
            return None
        if int(utcnow().timestamp()) > int(exp_str):
            return None
        return device_id
    except Exception:
        return None