# server/seed.py
from datetime import datetime, timedelta, timezone
import os
import sys

# Đảm bảo import được các module trong thư mục server/
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import auth
from crypto_ed25519 import generate_ed25519_keypair, sign_policy_ed25519
from database import Base, SessionLocal, engine
from deps import format_utc
import models

DEMO_PARENT_EMAIL = os.getenv("SEED_PARENT_EMAIL", "parent@ogk.local")
DEMO_PARENT_PASSWORD = os.getenv("SEED_PARENT_PASSWORD", "OgkParent@2026")
DEMO_CHILD_NAME = "Bé Minh"
DEMO_CHILD_BIRTH_YEAR = 2016


def seed():
    # 1. Đảm bảo bảng DB và cặp khóa Ed25519 đã sẵn sàng
    Base.metadata.create_all(bind=engine)
    generate_ed25519_keypair(overwrite=False)

    db = SessionLocal()
    try:
        # 2. Tạo tài khoản Phụ huynh (nếu chưa có)
        parent = (
            db.query(models.User)
            .filter(models.User.email == DEMO_PARENT_EMAIL)
            .first()
        )
        if not parent:
            parent = models.User(
                id=models.new_uuid(),
                email=DEMO_PARENT_EMAIL,
                password_hash=auth.hash_password(DEMO_PARENT_PASSWORD),
                full_name="Phụ huynh Demo",
                role=models.UserRole.PARENT,
            )
            db.add(parent)
            db.commit()
            db.refresh(parent)
            print(f"[+] Đã tạo tài khoản phụ huynh: {DEMO_PARENT_EMAIL}")
        else:
            print(f"[=] Đã tồn tại tài khoản phụ huynh: {DEMO_PARENT_EMAIL}")

        # 3. Tạo hồ sơ Trẻ (nếu chưa có)
        child = (
            db.query(models.Child)
            .filter(
                models.Child.parent_id == parent.id,
                models.Child.name == DEMO_CHILD_NAME,
            )
            .first()
        )
        if not child:
            child = models.Child(
                id=models.new_uuid(),
                parent_id=parent.id,
                name=DEMO_CHILD_NAME,
                birth_year=DEMO_CHILD_BIRTH_YEAR,
            )
            db.add(child)
            db.commit()
            db.refresh(child)
            print(f"[+] Đã tạo hồ sơ trẻ: {child.name} (child_id = {child.id})")
        else:
            print(f"[=] Đã tồn tại hồ sơ trẻ: {child.name} (child_id = {child.id})")

        # 4. Tạo Policy v1 mặc định đã ký Ed25519 (nếu chưa có)
        policy = (
            db.query(models.Policy)
            .filter(
                models.Policy.child_id == child.id,
                models.Policy.is_active == True,
            )
            .order_by(models.Policy.version.desc())
            .first()
        )
        if not policy:
            now = datetime.now(timezone.utc)
            expires = now + timedelta(days=7)
            policy_id = models.new_uuid()

            # Lịch tuần: 7 chuỗi 48 ký tự '0'/'1' (cho phép 07:00 - 21:00 -> slot 14..41)
            allowed_day = ("0" * 14) + ("1" * 28) + ("0" * 6)
            payload = {
                "timezone": "Asia/Ho_Chi_Minh",
                "daily_quota_sec": {
                    "weekday": 5400,  # 90 phút
                    "weekend": 7200,  # 120 phút
                },
                "weekly_schedule": {
                    "resolution_minutes": 30,
                    "days": [allowed_day for _ in range(7)],
                },
                "applications": {
                    "mode": "block_list",
                    "rules": [],
                },
                "domains": {
                    "default_action": "allow",
                    "rules": [
                        {
                            "domain": "example.test",
                            "include_subdomains": True,
                            "action": "block",
                        }
                    ],
                    "safesearch": True,
                },
            }

            signature = sign_policy_ed25519(
                policy_id=policy_id,
                version=1,
                issued_at=format_utc(now),
                expires_at=format_utc(expires),
                payload=payload,
            )
            policy = models.Policy(
                policy_id=policy_id,
                child_id=child.id,
                version=1,
                issued_at=now,
                expires_at=expires,
                payload=payload,
                signature=signature,
                is_active=True,
            )
            db.add(policy)
            db.commit()
            print(f"[+] Đã tạo Policy v1 (đã ký Ed25519): policy_id = {policy.policy_id}")
        else:
            print(f"[=] Đã tồn tại Policy active v{policy.version}: policy_id = {policy.policy_id}")

        print("\n=== THÔNG TIN ĐĂNG NHẬP DEMO ===")
        print(f"Email    : {DEMO_PARENT_EMAIL}")
        print(f"Password : {DEMO_PARENT_PASSWORD}")
        print(f"Child ID : {child.id}")
        print("================================")

    finally:
        db.close()


if __name__ == "__main__":
    seed()