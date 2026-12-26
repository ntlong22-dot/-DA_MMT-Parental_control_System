# server/test_api_v1.py
from datetime import datetime, timezone
import os
import sys
import uuid

# Đảm bảo import được các module trong thư mục server/
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from fastapi.testclient import TestClient
from crypto_ed25519 import verify_policy_ed25519
from database import SessionLocal
from main import app
import models
import seed

PARENT_EMAIL = os.getenv("SEED_PARENT_EMAIL", "parent@ogk.local")
PARENT_PASSWORD = os.getenv("SEED_PARENT_PASSWORD", "OgkParent@2026")


def run_api_tests():
    print("=== BẮT ĐẦU TEST END-TO-END API /api/v1 ===")

    # Đảm bảo đã có dữ liệu mẫu (phụ huynh, trẻ, policy v1)
    seed.seed()

    db = SessionLocal()
    child = (
        db.query(models.Child)
        .join(models.User)
        .filter(models.User.email == PARENT_EMAIL)
        .first()
    )
    db.close()
    assert child is not None, "Không tìm thấy hồ sơ trẻ demo sau khi seed!"
    child_id = child.id

    # Dùng base_url https://testserver để Cookie có cờ Secure hoạt động bình thường
    client = TestClient(app, base_url="https://testserver")

    # 1. Kiểm tra /health
    r = client.get("/health")
    assert r.status_code == 200, f"/health lỗi: {r.text}"
    print("[1] GET /health: PASS")

    # 2. Đăng nhập Phụ huynh
    r = client.post(
        "/login",
        data={"email": PARENT_EMAIL, "password": PARENT_PASSWORD},
        follow_redirects=False,
    )
    assert r.status_code == 303, f"Đăng nhập thất bại: {r.status_code} {r.text}"
    csrf_token = client.cookies.get("ogk_csrf")
    assert csrf_token, "Thiếu cookie ogk_csrf sau khi đăng nhập!"
    parent_headers = {"X-CSRF-Token": csrf_token}
    print("[2] POST /login (Session + CSRF): PASS")

    # 3. Tạo mã ghép đôi 8 ký tự
    r = client.post(
        "/api/v1/parent/pairing-codes",
        json={"child_id": child_id},
        headers=parent_headers,
    )
    assert r.status_code == 201, f"Tạo mã ghép đôi lỗi: {r.status_code} {r.text}"
    pairing_code = r.json()["pairing_code"]
    assert len(pairing_code) == 8
    print(f"[3] POST /parent/pairing-codes ({pairing_code}): PASS")

    # 4. Agent ghép đôi (Enroll) & xác minh chữ ký Ed25519 của policy nhúng
    install_id = str(uuid.uuid4())
    r = client.post(
        "/api/v1/devices/enroll",
        json={
            "pairing_code": pairing_code,
            "install_id": install_id,
            "agent_version": "0.1.0-test",
        },
    )
    assert r.status_code == 201, f"Enroll lỗi: {r.status_code} {r.text}"
    enroll_data = r.json()
    device_id = enroll_data["device_id"]
    access_token = enroll_data["access_token"]
    refresh_token = enroll_data["refresh_token"]
    embedded_policy = enroll_data["policy"]

    assert "issued_at" in embedded_policy, "LỖI: Policy nhúng thiếu trường issued_at!"
    is_valid_sig = verify_policy_ed25519(
        policy_id=embedded_policy["policy_id"],
        version=embedded_policy["version"],
        issued_at=embedded_policy["issued_at"],
        expires_at=embedded_policy["expires_at"],
        payload=embedded_policy["payload"],
        signature_b64=embedded_policy["signature"],
    )
    assert is_valid_sig, "LỖI: Chữ ký Ed25519 trong policy nhúng không hợp lệ!"
    print("[4] POST /devices/enroll + Ed25519 Verify (có issued_at): PASS")

    # 5. Xoay vòng Refresh Token
    r = client.post("/api/v1/devices/token/refresh", json={"refresh_token": refresh_token})
    assert r.status_code == 200, f"Refresh token lỗi: {r.text}"
    new_tokens = r.json()
    access_token = new_tokens["access_token"]
    device_headers = {"Authorization": f"Bearer {access_token}"}

    # Thử dùng lại refresh_token cũ -> phải bị 401
    r_reuse = client.post("/api/v1/devices/token/refresh", json={"refresh_token": refresh_token})
    assert r_reuse.status_code == 401, "LỖI: Refresh token cũ vẫn dùng lại được!"
    print("[5] POST /devices/token/refresh (Xoay vòng & chặn token cũ): PASS")

    # 6. Phụ huynh gửi lệnh khẩn grant_time
    r = client.post(
        f"/api/v1/parent/devices/{device_id}/commands",
        json={"type": "grant_time", "parameters": {"minutes": 15}},
        headers=parent_headers,
    )
    assert r.status_code == 202, f"Gửi lệnh khẩn lỗi: {r.status_code} {r.text}"
    command_id = r.json()["command_id"]
    print(f"[6] POST /parent/devices/{device_id}/commands: PASS")

    # 7. Agent gửi Heartbeat (status=needs_attention) & nhận lệnh
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    r = client.post(
        "/api/v1/devices/heartbeat",
        json={
            "agent_version": "0.1.0-test",
            "policy_version": embedded_policy["version"],
            "status": "needs_attention",
            "quota_used_sec": 600,
            "client_time": now_iso,
        },
        headers=device_headers,
    )
    assert r.status_code == 200, f"Heartbeat lỗi: {r.status_code} {r.text}"
    cmds = r.json().get("commands", [])
    assert any(c["command_id"] == command_id for c in cmds), "Heartbeat không trả về lệnh đang chờ!"

    # 8. Agent xác nhận lệnh (ACK)
    r = client.post(
        f"/api/v1/devices/commands/{command_id}/ack",
        json={"status": "applied", "applied_at": now_iso},
        headers=device_headers,
    )
    assert r.status_code == 200, f"ACK lệnh lỗi: {r.status_code} {r.text}"
    print("[7] Heartbeat (needs_attention) + Nhận lệnh + ACK: PASS")

    # 9. Agent lấy Policy qua GET /devices/policy
    r = client.get("/api/v1/devices/policy", headers=device_headers)
    assert r.status_code == 200, f"GET /devices/policy lỗi: {r.text}"
    assert r.json()["version"] == embedded_policy["version"]
    print("[8] GET /devices/policy: PASS")

    # 10. Agent gửi lô sự kiện (Idempotent batch)
    idem_key = str(uuid.uuid4())
    batch_payload = {
        "events": [
            {
                "ts": now_iso,
                "device_id": device_id,
                "child_id": child_id,
                "type": "app_stop",
                "subject": "notepad.exe",
                "duration_sec": 300,
                "policy_id": embedded_policy["policy_id"],
            },
            {
                "ts": now_iso,
                "device_id": device_id,
                "child_id": child_id,
                "type": "blocked_domain",
                "subject": "example.test",
                "duration_sec": 0,
                "policy_id": embedded_policy["policy_id"],
            },
        ]
    }
    r1 = client.post(
        "/api/v1/devices/events:batch",
        json=batch_payload,
        headers={**device_headers, "Idempotency-Key": idem_key},
    )
    assert r1.status_code == 202, f"events:batch lỗi: {r1.status_code} {r1.text}"
    assert r1.json()["accepted"] == 2 and r1.json()["rejected"] == 0

    # Gửi lại đúng Idempotency-Key
    r2 = client.post(
        "/api/v1/devices/events:batch",
        json=batch_payload,
        headers={**device_headers, "Idempotency-Key": idem_key},
    )
    assert r2.status_code == 202
    assert r2.json() == r1.json(), "LỖI: Kết quả retry Idempotency-Key không khớp!"
    print("[9] POST /devices/events:batch + Idempotency-Key: PASS")

    # 11. Agent gửi yêu cầu xin thêm giờ với object rỗng {}
    r = client.post("/api/v1/devices/unlock-requests", json={}, headers=device_headers)
    assert r.status_code == 201, f"unlock-requests lỗi: {r.status_code} {r.text}"
    print("[10] POST /devices/unlock-requests (payload rỗng {}): PASS")

    # 12. Phụ huynh xem báo cáo ngày hôm nay
    today_str = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    r = client.get(
        f"/api/v1/parent/children/{child_id}/reports/daily?date={today_str}",
        headers=parent_headers,
    )
    assert r.status_code == 200, f"Báo cáo ngày lỗi: {r.status_code} {r.text}"
    report = r.json()
    assert report["total_duration_sec"] >= 300
    assert report["blocked_count"] >= 1
    print(f"[11] GET /parent/children/{child_id}/reports/daily: PASS")

    print("\n>>> TẤT CẢ KIỂM TRA API /api/v1 ĐỀU THÀNH CÔNG! <<<")


if __name__ == "__main__":
    run_api_tests()