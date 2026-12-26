# server/crypto_ed25519.py
import base64
import json
import os
from pathlib import Path
from typing import Any, Dict

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

try:
    import rfc8785
except ImportError:
    rfc8785 = None

KEYS_DIR = Path(os.getenv("OGK_KEYS_DIR", Path(__file__).parent / "keys"))
PRIVATE_KEY_PATH = KEYS_DIR / "private.pem"
PUBLIC_KEY_PATH = KEYS_DIR / "public.pem"


def generate_ed25519_keypair(overwrite: bool = False) -> tuple[Path, Path]:
    """Tạo và lưu cặp khóa Ed25519 ra file private.pem (Server) và public.pem (Agent)."""
    KEYS_DIR.mkdir(parents=True, exist_ok=True)

    if PRIVATE_KEY_PATH.exists() and PUBLIC_KEY_PATH.exists() and not overwrite:
        return PRIVATE_KEY_PATH, PUBLIC_KEY_PATH

    private_key = Ed25519PrivateKey.generate()
    public_key = private_key.public_key()

    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    PRIVATE_KEY_PATH.write_bytes(private_pem)
    PUBLIC_KEY_PATH.write_bytes(public_pem)

    # Giới hạn quyền đọc private.pem trên hệ điều hành Unix (Windows bỏ qua)
    try:
        os.chmod(PRIVATE_KEY_PATH, 0o600)
    except OSError:
        pass

    return PRIVATE_KEY_PATH, PUBLIC_KEY_PATH


def load_private_key() -> Ed25519PrivateKey:
    """Nạp private.pem của Server để ký policy."""
    if not PRIVATE_KEY_PATH.exists():
        generate_ed25519_keypair()
    data = PRIVATE_KEY_PATH.read_bytes()
    key = serialization.load_pem_private_key(data, password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise TypeError("Khóa private.pem không phải Ed25519.")
    return key


def load_public_key() -> Ed25519PublicKey:
    """Nạp public.pem để xác minh chữ ký (Agent sẽ dùng file public.pem này)."""
    if not PUBLIC_KEY_PATH.exists():
        generate_ed25519_keypair()
    data = PUBLIC_KEY_PATH.read_bytes()
    key = serialization.load_pem_public_key(data)
    if not isinstance(key, Ed25519PublicKey):
        raise TypeError("Khóa public.pem không phải Ed25519.")
    return key


def canonicalize_policy_for_signing(
    policy_id: str,
    version: int,
    issued_at: str,
    expires_at: str,
    payload: Dict[str, Any],
) -> bytes:
    """
    Chuẩn hóa JSON theo RFC 8785 (JCS) cho đúng 5 trường quy định trong API Contract v1:
    policy_id, version, issued_at, expires_at, payload.
    """
    obj = {
        "policy_id": policy_id,
        "version": version,
        "issued_at": issued_at,
        "expires_at": expires_at,
        "payload": payload,
    }
    if rfc8785 is not None:
        return rfc8785.dumps(obj)

    # Fallback khi chưa cài gói rfc8785
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def sign_policy_ed25519(
    policy_id: str,
    version: int,
    issued_at: str,
    expires_at: str,
    payload: Dict[str, Any],
) -> str:
    """Ký policy bằng private.pem và trả về chữ ký Ed25519 dạng Base64."""
    canonical_bytes = canonicalize_policy_for_signing(
        policy_id=policy_id,
        version=version,
        issued_at=issued_at,
        expires_at=expires_at,
        payload=payload,
    )
    private_key = load_private_key()
    sig_bytes = private_key.sign(canonical_bytes)
    return base64.b64encode(sig_bytes).decode("ascii")


def verify_policy_ed25519(
    policy_id: str,
    version: int,
    issued_at: str,
    expires_at: str,
    payload: Dict[str, Any],
    signature_b64: str,
    public_key: Ed25519PublicKey | None = None,
) -> bool:
    """Xác minh chữ ký Ed25519 (Base64) bằng public.pem."""
    try:
        canonical_bytes = canonicalize_policy_for_signing(
            policy_id=policy_id,
            version=version,
            issued_at=issued_at,
            expires_at=expires_at,
            payload=payload,
        )
        sig_bytes = base64.b64decode(signature_b64, validate=True)
        pub = public_key or load_public_key()
        pub.verify(sig_bytes, canonical_bytes)
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


if __name__ == "__main__":
    priv_path, pub_path = generate_ed25519_keypair(overwrite=False)
    print(f"Đã sẵn sàng cặp khóa Ed25519:")
    print(f"  - Private (CHỈ GIỮ Ở SERVER): {priv_path}")
    print(f"  - Public  (GỬI CHO NGƯỜI B) : {pub_path}")