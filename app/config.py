from __future__ import annotations

import os
import secrets
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
DEFAULT_DB_PATH = DATA_DIR / "recovery_system.db"
PEPPER_FILE_PATH = DATA_DIR / ".server_pepper"

# Bảng chữ cái Crockford Base32 (đúng 32 ký tự = 5 bit/ký tự, loại bỏ I, L, O, U dễ nhầm)
RECOVERY_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
RECOVERY_CODE_LENGTH = 16       # 16 * 5 = 80 bit entropy (2^80 khả năng)
RECOVERY_CODE_GROUP_SIZE = 4    # Định dạng XXXX-XXXX-XXXX-XXXX
RECOVERY_CODE_COUNT = 8         # 8 mã khôi phục mỗi bộ
RECOVERY_CODE_TTL_DAYS = 90     # Thời hạn hiệu lực mặc định: 90 ngày

# Phiên đăng nhập & phiên khôi phục
SESSION_TTL_HOURS = 12
RECOVERY_SESSION_TTL_MINUTES = 15

# Chính sách chống Brute-Force (Rate Limiting / Lockout)
MAX_FAILED_RECOVERY_ATTEMPTS = 5
MAX_FAILED_LOGIN_ATTEMPTS = 5
MAX_FAILED_REAUTH_ATTEMPTS = 5
ATTEMPT_WINDOW_MINUTES = 15
LOCKOUT_DURATION_MINUTES = 15


def get_server_pepper(pepper_path: Path = PEPPER_FILE_PATH) -> bytes:
    """Lấy khóa bí mật server (pepper 256-bit) từ biến môi trường hoặc sinh mới bằng CSPRNG."""
    env_pepper = os.environ.get("RECOVERY_SERVER_PEPPER")
    if env_pepper:
        return env_pepper.encode("utf-8")

    pepper_path.parent.mkdir(parents=True, exist_ok=True)
    if pepper_path.exists():
        hex_val = pepper_path.read_text(encoding="utf-8").strip()
        if hex_val:
            return bytes.fromhex(hex_val)

    new_pepper = secrets.token_bytes(32)  # 256-bit CSPRNG pepper
    pepper_path.write_text(new_pepper.hex(), encoding="utf-8")
    return new_pepper
