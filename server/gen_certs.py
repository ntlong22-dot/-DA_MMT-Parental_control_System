# server/gen_certs.py
from datetime import datetime, timedelta, timezone
import hashlib
import ipaddress
from pathlib import Path
import socket
import sys

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

BASE_DIR = Path(__file__).resolve().parent
CERTS_DIR = BASE_DIR / "certs"
CERT_PATH = CERTS_DIR / "server.crt"
KEY_PATH = CERTS_DIR / "server.key"
PUB_ED25519_PATH = BASE_DIR / "keys" / "public.pem"


def detect_lan_ip() -> str:
    """Tự động dò địa chỉ IP LAN hiện tại của máy."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        return s.getsockname()[0]
    except Exception:
        return "127.0.0.1"
    finally:
        s.close()


def generate_self_signed_cert(extra_ips: list[str]) -> tuple[Path, Path, str]:
    CERTS_DIR.mkdir(parents=True, exist_ok=True)

    # Tạo danh sách SAN (Subject Alternative Name) bắt buộc để TLS xác minh hostname/IP
    san_entries: list[x509.GeneralName] = [
        x509.DNSName("localhost"),
        x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
    ]
    seen_ips = {"127.0.0.1"}

    for raw_ip in [detect_lan_ip(), *extra_ips]:
        ip_str = raw_ip.strip()
        if not ip_str or ip_str in seen_ips:
            continue
        try:
            san_entries.append(x509.IPAddress(ipaddress.ip_address(ip_str)))
            seen_ips.add(ip_str)
        except ValueError:
            san_entries.append(x509.DNSName(ip_str))

    # 1. Sinh khóa riêng RSA 2048-bit
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    # 2. Tạo chứng chỉ X.509 tự ký (hạn 365 ngày)
    now = datetime.now(timezone.utc)
    subject = issuer = x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, "VN"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "OGK Parental Control LAN"),
            x509.NameAttribute(NameOID.COMMON_NAME, "OGK-Server"),
        ]
    )

    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=365))
        .add_extension(x509.SubjectAlternativeName(san_entries), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(private_key, hashes.SHA256())
    )

    # 3. Lưu server.key và server.crt (PEM)
    KEY_PATH.write_bytes(
        private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    CERT_PATH.write_bytes(cert.public_bytes(serialization.Encoding.PEM))

    # 4. Tính Certificate Pin: SHA-256 (lowercase hex) của leaf cert ở định dạng DER
    der_bytes = cert.public_bytes(serialization.Encoding.DER)
    pin_sha256 = hashlib.sha256(der_bytes).hexdigest().lower()

    return CERT_PATH, KEY_PATH, pin_sha256


if __name__ == "__main__":
    # Có thể truyền thêm IP/hostname qua dòng lệnh, ví dụ: python gen_certs.py 192.168.1.50
    extra = sys.argv[1:]
    cert_path, key_path, pin = generate_self_signed_cert(extra)
    lan_ip = detect_lan_ip()

    print("=== ĐÃ TẠO CHỨNG CHỈ HTTPS (TLS 1.2+) THÀNH CÔNG ===")
    print(f"Cert   : {cert_path}")
    print(f"Key    : {key_path}  (TUYỆT ĐỐI KHÔNG gửi đi, thêm vào .gitignore)")
    print(f"URL    : https://{lan_ip}:8443")
    print("\n=== THÔNG TIN GỬI CHO NGƯỜI B (AGENT) ===")
    print(f"1. Certificate Pin (SHA-256 DER lowercase hex):\n   {pin}")
    print(f"2. File khóa công khai Ed25519:\n   {PUB_ED25519_PATH}")
    print(f"3. File chứng chỉ công khai (nếu Agent cần trust/import):\n   {cert_path}")