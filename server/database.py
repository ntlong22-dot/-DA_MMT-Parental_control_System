# server/database.py
import os
from sqlalchemy import create_engine, event
from sqlalchemy.orm import declarative_base, sessionmaker

# Lấy đường dẫn DB từ biến môi trường hoặc dùng file cục bộ mặc định
DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./ogk_server.db")

engine = create_engine(
    DATABASE_URL,
    connect_args={"check_same_thread": False},  # Bắt buộc cho SQLite khi chạy với FastAPI
    pool_pre_ping=True,
)


@event.listens_for(engine, "connect")
def set_sqlite_pragma(dbapi_connection, connection_record):
    """Bật chế độ WAL và Foreign Keys cho mọi kết nối SQLite."""
    cursor = dbapi_connection.cursor()
    cursor.execute("PRAGMA journal_mode=WAL;")
    cursor.execute("PRAGMA synchronous=NORMAL;")
    cursor.execute("PRAGMA foreign_keys=ON;")
    cursor.close()


SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()


def get_db():
    """Dependency injection cho FastAPI routes."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()