# server/models.py
from datetime import datetime, timezone
import enum
import uuid

from database import Base
from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    Enum,
    ForeignKey,
    Index,
    Integer,
    JSON,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import relationship


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def new_uuid() -> str:
    return str(uuid.uuid4())


# --- CÁC ENUM CHUẨN HÓA THEO OGK API CONTRACT v1 ---
class UserRole(str, enum.Enum):
    PARENT = "parent"
    CHILD_VIEW = "child-view"
    ADMIN = "admin"


class DeviceStatus(str, enum.Enum):
    ONLINE = "online"
    OFFLINE_RECOVERED = "offline_recovered"
    NEEDS_ATTENTION = "needs_attention"


class EventType(str, enum.Enum):
    APP_START = "app_start"
    APP_STOP = "app_stop"
    DOMAIN_QUERY = "domain_query"
    BLOCKED_APP = "blocked_app"
    BLOCKED_DOMAIN = "blocked_domain"
    QUOTA_WARNING = "quota_warning"
    LOCKED = "locked"
    UNLOCK_REQUEST = "unlock_request"
    OVERRIDE_GRANTED = "override_granted"


class CommandType(str, enum.Enum):
    LOCK = "lock"
    UNLOCK = "unlock"
    GRANT_TIME = "grant_time"
    WIPE_CACHE = "wipe_cache"  # Dùng khi phụ huynh gọi DELETE /parent/children/{child_id}/data


class CommandStatus(str, enum.Enum):
    QUEUED = "queued"
    DELIVERED = "delivered"
    APPLIED = "applied"
    REJECTED = "rejected"
    EXPIRED = "expired"
    FAILED = "failed"


class RequestStatus(str, enum.Enum):
    PENDING = "pending"
    APPROVED = "approved"
    DENIED = "denied"


# --- 1. NGƯỜI DÙNG (PHỤ HUYNH / ADMIN) ---
class User(Base):
    __tablename__ = "users"

    id = Column(String(36), primary_key=True, default=new_uuid, index=True)
    email = Column(String(255), unique=True, index=True, nullable=False)
    password_hash = Column(String(255), nullable=False)  # Argon2id
    full_name = Column(String(120), nullable=False)
    role = Column(Enum(UserRole), default=UserRole.PARENT, nullable=False)

    # Chống brute-force (sai 5 lần khóa 15 phút)
    failed_login_attempts = Column(Integer, default=0, nullable=False)
    locked_until = Column(DateTime(timezone=True), nullable=True)

    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    children = relationship("Child", back_populates="parent", cascade="all, delete-orphan")
    pairing_codes = relationship("PairingCode", back_populates="parent", cascade="all, delete-orphan")
    audit_logs = relationship("AuditLog", back_populates="actor")


# --- 2. HỒ SƠ TRẺ ---
class Child(Base):
    __tablename__ = "children"

    id = Column(String(36), primary_key=True, default=new_uuid, index=True)
    parent_id = Column(String(36), ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    name = Column(String(100), nullable=False)
    birth_year = Column(Integer, nullable=True)
    pin_hash = Column(String(255), nullable=True)  # Cho chế độ child-view

    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    parent = relationship("User", back_populates="children")
    devices = relationship("Device", back_populates="child", cascade="all, delete-orphan")
    policies = relationship("Policy", back_populates="child", cascade="all, delete-orphan")
    events = relationship("Event", back_populates="child", cascade="all, delete-orphan")
    unlock_requests = relationship("UnlockRequest", back_populates="child", cascade="all, delete-orphan")


# --- 3. THIẾT BỊ (MÁY WINDOWS CỦA TRẺ) ---
class Device(Base):
    __tablename__ = "devices"

    id = Column(String(36), primary_key=True, default=new_uuid, index=True)
    child_id = Column(String(36), ForeignKey("children.id", ondelete="CASCADE"), nullable=False)
    name = Column(String(120), nullable=False, default="Máy tính của trẻ")

    # Theo Contract v1: UUID ngẫu nhiên do agent tạo khi cài, KHÔNG lấy MAC/serial
    install_id = Column(String(36), unique=True, index=True, nullable=False)
    agent_version = Column(String(32), nullable=False, default="0.1.0")

    # Refresh token lưu dạng hash, hỗ trợ xoay vòng (rotation) và thu hồi
    refresh_token_hash = Column(String(255), nullable=True, index=True)
    is_revoked = Column(Boolean, default=False, nullable=False)
    revoked_at = Column(DateTime(timezone=True), nullable=True)

    # Trạng thái cập nhật qua Heartbeat 60s
    current_policy_version = Column(Integer, default=0, nullable=False)
    quota_used_sec = Column(Integer, default=0, nullable=False)
    status = Column(Enum(DeviceStatus), default=DeviceStatus.ONLINE, nullable=False)
    last_heartbeat_at = Column(DateTime(timezone=True), nullable=True)
    last_client_time = Column(DateTime(timezone=True), nullable=True)
    enrolled_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    child = relationship("Child", back_populates="devices")
    events = relationship("Event", back_populates="device", cascade="all, delete-orphan")
    event_batches = relationship("EventBatch", back_populates="device", cascade="all, delete-orphan")
    commands = relationship("Command", back_populates="device", cascade="all, delete-orphan")
    unlock_requests = relationship("UnlockRequest", back_populates="device", cascade="all, delete-orphan")


# --- 4. MÃ GHÉP ĐÔI (8 KÝ TỰ IN HOA, DÙNG 1 LẦN, HẠN 10 PHÚT) ---
class PairingCode(Base):
    __tablename__ = "pairing_codes"

    id = Column(String(36), primary_key=True, default=new_uuid, index=True)
    code_hash = Column(String(255), unique=True, index=True, nullable=False)  # Không lưu plain code vào DB/log
    parent_id = Column(String(36), ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    child_id = Column(String(36), ForeignKey("children.id", ondelete="CASCADE"), nullable=False)

    expires_at = Column(DateTime(timezone=True), nullable=False)
    is_used = Column(Boolean, default=False, nullable=False)
    used_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    parent = relationship("User", back_populates="pairing_codes")


# --- 5. CHÍNH SÁCH (VERSION TĂNG DẦN + CHỮ KÝ ED25519) ---
class Policy(Base):
    __tablename__ = "policies"

    policy_id = Column(String(36), primary_key=True, default=new_uuid, index=True)
    child_id = Column(String(36), ForeignKey("children.id", ondelete="CASCADE"), nullable=False)
    version = Column(Integer, nullable=False, default=1)

    issued_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    expires_at = Column(DateTime(timezone=True), nullable=False)

    # Lưu đúng cấu trúc `payload` trong API Contract v1:
    # { timezone, daily_quota_sec, weekly_schedule (7 chuỗi 48 ký tự '0'/'1'), applications, domains }
    payload = Column(JSON, nullable=False)

    # Chữ ký Ed25519 dạng Base64 trên JSON RFC 8785 của (policy_id, version, issued_at, expires_at, payload)
    signature = Column(Text, nullable=False)

    is_active = Column(Boolean, default=True, nullable=False)

    __table_args__ = (
        UniqueConstraint("child_id", "version", name="uq_child_policy_version"),
    )

    child = relationship("Child", back_populates="policies")
    events = relationship("Event", back_populates="policy")


# --- 6. LÔ SỰ KIỆN (LƯU IDEMPOTENCY-KEY & KẾT QUẢ XỬ LÝ) ---
class EventBatch(Base):
    __tablename__ = "event_batches"

    id = Column(String(36), primary_key=True, default=new_uuid, index=True)
    # Giá trị từ header Idempotency-Key (UUID của lô)
    idempotency_key = Column(String(64), unique=True, index=True, nullable=False)
    device_id = Column(String(36), ForeignKey("devices.id", ondelete="CASCADE"), nullable=False)

    accepted_count = Column(Integer, default=0, nullable=False)
    rejected_count = Column(Integer, default=0, nullable=False)
    response_body = Column(JSON, nullable=False)  # Trả lại đúng JSON này nếu client retry cùng key

    received_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    device = relationship("Device", back_populates="event_batches")
    events = relationship("Event", back_populates="batch", cascade="all, delete-orphan")


# --- 7. SỰ KIỆN HOẠT ĐỘNG (ĐÚNG 7 TRƯỜNG THEO PRIVACY.md & CONTRACT v1) ---
class Event(Base):
    __tablename__ = "events"

    id = Column(String(36), primary_key=True, default=new_uuid, index=True)
    batch_id = Column(String(36), ForeignKey("event_batches.id", ondelete="CASCADE"), nullable=True, index=True)

    # 7 trường bắt buộc
    ts = Column(DateTime(timezone=True), index=True, nullable=False)
    device_id = Column(String(36), ForeignKey("devices.id", ondelete="CASCADE"), nullable=False)
    child_id = Column(String(36), ForeignKey("children.id", ondelete="CASCADE"), nullable=False)
    type = Column(Enum(EventType), index=True, nullable=False)
    subject = Column(String(255), nullable=False)  # Tên app hoặc tên miền cấp hai (SLD)
    duration_sec = Column(Integer, default=0, nullable=False)
    policy_id = Column(String(36), ForeignKey("policies.policy_id", ondelete="SET NULL"), nullable=True)

    batch = relationship("EventBatch", back_populates="events")
    device = relationship("Device", back_populates="events")
    child = relationship("Child", back_populates="events")
    policy = relationship("Policy", back_populates="events")

    __table_args__ = (
        Index("ix_events_child_ts", "child_id", "ts"),
    )


# --- 8. LỆNH KHẨN (GỬI QUA WSS HOẶC KÈM HEARTBEAT) ---
class Command(Base):
    __tablename__ = "commands"

    command_id = Column(String(36), primary_key=True, default=new_uuid, index=True)
    device_id = Column(String(36), ForeignKey("devices.id", ondelete="CASCADE"), nullable=False)
    type = Column(Enum(CommandType), nullable=False)
    parameters = Column(JSON, default=dict, nullable=False)  # Ví dụ: {"minutes": 15}
    status = Column(Enum(CommandStatus), default=CommandStatus.QUEUED, nullable=False)

    issued_by_id = Column(String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    issued_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    expires_at = Column(DateTime(timezone=True), nullable=False)
    applied_at = Column(DateTime(timezone=True), nullable=True)

    device = relationship("Device", back_populates="commands")


# --- 9. YÊU CẦU "XIN THÊM GIỜ" TỪ TRẺ ---
class UnlockRequest(Base):
    __tablename__ = "unlock_requests"

    id = Column(String(36), primary_key=True, default=new_uuid, index=True)
    child_id = Column(String(36), ForeignKey("children.id", ondelete="CASCADE"), nullable=False)
    device_id = Column(String(36), ForeignKey("devices.id", ondelete="CASCADE"), nullable=False)
    requested_minutes = Column(Integer, default=15, nullable=False)
    reason = Column(String(255), nullable=True)
    status = Column(Enum(RequestStatus), default=RequestStatus.PENDING, nullable=False)

    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    resolved_at = Column(DateTime(timezone=True), nullable=True)

    child = relationship("Child", back_populates="unlock_requests")
    device = relationship("Device", back_populates="unlock_requests")


# --- 10. NHẬT KÝ KIỂM TOÁN (MINH BẠCH - TRẺ ĐƯỢC XEM) ---
class AuditLog(Base):
    __tablename__ = "audit_logs"

    id = Column(String(36), primary_key=True, default=new_uuid, index=True)
    actor_id = Column(String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    actor_role = Column(String(30), nullable=False)
    child_id = Column(String(36), ForeignKey("children.id", ondelete="SET NULL"), nullable=True, index=True)

    action = Column(String(100), nullable=False)
    ip_address = Column(String(64), nullable=False)
    old_value = Column(JSON, nullable=True)
    new_value = Column(JSON, nullable=True)

    created_at = Column(DateTime(timezone=True), default=utcnow, index=True, nullable=False)

    actor = relationship("User", back_populates="audit_logs")