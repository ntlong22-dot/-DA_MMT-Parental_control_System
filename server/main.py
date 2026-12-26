# server/main.py
import asyncio
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
import os
import ssl

from fastapi import FastAPI
import uvicorn

from database import Base, SessionLocal, engine
from errors import register_error_handlers
import models
from routers import dashboard, enroll, reports, sync

# Khởi tạo toàn bộ bảng trong SQLite (WAL đã bật trong database.py)
Base.metadata.create_all(bind=engine)


async def cleanup_old_events_loop():
    """Tác vụ nền tự động xóa sự kiện cũ hơn 90 ngày (chạy mỗi 24 giờ)."""
    while True:
        try:
            db = SessionLocal()
            cutoff = datetime.now(timezone.utc) - timedelta(days=90)
            deleted = db.query(models.Event).filter(models.Event.ts < cutoff).delete()
            db.commit()
            if deleted > 0:
                print(f"[CLEANUP] Đã xóa {deleted} sự kiện quá 90 ngày.")
            db.close()
        except Exception as e:
            print(f"[CLEANUP ERROR] {e}")
        await asyncio.sleep(86400)


@asynccontextmanager
async def lifespan(app: FastAPI):
    task = asyncio.create_task(cleanup_old_events_loop())
    yield
    task.cancel()


app = FastAPI(
    title="OGK-Server (LAN)",
    description="Hệ thống quản lý việc sử dụng máy tính của trẻ em - API v1",
    version="1.0.0",
    lifespan=lifespan,
)

# Gắn middleware request_id và xử lý lỗi JSON thống nhất
register_error_handlers(app)

# Gắn toàn bộ router /api/v1
app.include_router(dashboard.router)
app.include_router(enroll.router)
app.include_router(sync.router)
app.include_router(reports.router)


@app.get("/health", tags=["System"])
def health_check():
    """Kiểm tra trạng thái Server."""
    return {"status": "ok", "time": datetime.now(timezone.utc).isoformat()}


if __name__ == "__main__":
    CERT_FILE = os.getenv("SSL_CERT_FILE", "certs/server.crt")
    KEY_FILE = os.getenv("SSL_KEY_FILE", "certs/server.key")
    HOST = os.getenv("HOST", "0.0.0.0")
    PORT = int(os.getenv("PORT", 8443))

    if os.path.exists(CERT_FILE) and os.path.exists(KEY_FILE):
        print(f"Khởi chạy OGK-Server HTTPS (TLS 1.2+) tại https://{HOST}:{PORT}")
        uvicorn.run(
            "main:app",
            host=HOST,
            port=PORT,
            ssl_keyfile=KEY_FILE,
            ssl_certfile=CERT_FILE,
            ssl_version=ssl.PROTOCOL_TLS_SERVER,
            ssl_ciphers="TLSv1.2:TLSv1.3",
            reload=False,
        )
    else:
        print(f"[LƯU Ý] Chưa thấy {CERT_FILE} / {KEY_FILE}. Chạy tạm HTTP tại http://127.0.0.1:8000 để test API.")
        uvicorn.run("main:app", host="127.0.0.1", port=8000, reload=True)

