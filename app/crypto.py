from __future__ import annotations

import hashlib
import hmac
import math
import re
import secrets
from typing import List, Tuple

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

from .config import (
    RECOVERY_ALPHABET,
    RECOVERY_CODE_COUNT,
    RECOVERY_CODE_GROUP_SIZE,
    RECOVERY_CODE_LENGTH,
)

# Argon2id (RFC 9106 / OWASP) cho mật khẩu người dùng
_password_hasher = PasswordHasher(
    time_cost=2,
    memory_cost=65536,  # 64 MiB
    parallelism=1,
    hash_len=32,
    salt_len=16,
)

# Hash Argon2id giả lập dùng khi tài khoản không tồn tại để đồng nhất thời gian phản hồi (chống dò tài khoản)
DUMMY_PASSWORD_HASH = _password_hasher.hash("dummy-constant-time-sentinel-2026")


def hash_password(password: str) -> str:
    """Băm mật khẩu người dùng bằng Argon2id (tự động sinh salt 128-bit bằng CSPRNG)."""
    return _password_hasher.hash(password)


def verify_password(password: str, password_hash: str) -> bool:
    """Xác minh mật khẩu bằng Argon2id (an toàn trước timing attack)."""
    try:
        return _password_hasher.verify(password_hash, password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def calculate_entropy_bits(
    alphabet_size: int = len(RECOVERY_ALPHABET),
    length: int = RECOVERY_CODE_LENGTH,
) -> float:
    """Tính độ bất định (entropy) theo bit: H = L * log2(|Alphabet|)."""
    return round(length * math.log2(alphabet_size), 2)


def format_recovery_code(raw_canonical: str, group_size: int = RECOVERY_CODE_GROUP_SIZE) -> str:
    """Định dạng mã dạng XXXX-XXXX-XXXX-XXXX giúp người dùng dễ đọc và sao chép."""
    return "-".join(
        raw_canonical[i : i + group_size]
        for i in range(0, len(raw_canonical), group_size)
    )


def canonicalize_recovery_code(code: str) -> str:
    """Chuẩn hóa mã nhập vào: xóa dấu gạch ngang/khoảng trắng và chuyển chữ hoa."""
    return re.sub(r"[\s\-_]+", "", code.strip().upper())


def is_valid_recovery_code_format(code: str) -> bool:
    """Kiểm tra mã sau chuẩn hóa có đúng 16 ký tự thuộc bảng Crockford Base32 hay không."""
    canonical = canonicalize_recovery_code(code)
    return len(canonical) == RECOVERY_CODE_LENGTH and all(
        ch in RECOVERY_ALPHABET for ch in canonical
    )


def generate_recovery_codes(
    count: int = RECOVERY_CODE_COUNT,
    length: int = RECOVERY_CODE_LENGTH,
) -> List[str]:
    """
    Sinh bộ mã khôi phục dùng CSPRNG của hệ điều hành (module `secrets`).
    Đảm bảo không trùng lặp trong cùng một bộ mã.
    """
    codes: List[str] = []
    seen: set[str] = set()
    while len(codes) < count:
        raw = "".join(secrets.choice(RECOVERY_ALPHABET) for _ in range(length))
        if raw not in seen:
            seen.add(raw)
            codes.append(format_recovery_code(raw))
    return codes


def hash_recovery_code(
    code: str,
    pepper: bytes,
    salt_hex: str | None = None,
) -> Tuple[str, str]:
    """
    Băm mã khôi phục bằng HMAC-SHA256 kết hợp:
    - Per-code random salt (128-bit sinh từ CSPRNG)
    - Server-side pepper (256-bit bí mật trên server)
    Trả về (salt_hex, hmac_digest_hex). Không bao giờ lưu bản rõ.
    """
    canonical = canonicalize_recovery_code(code)
    if salt_hex is None:
        salt_hex = secrets.token_hex(16)  # 128-bit salt ngẫu nhiên cho từng mã

    message = f"{salt_hex}:{canonical}".encode("utf-8")
    digest_hex = hmac.new(pepper, message, hashlib.sha256).hexdigest()
    return salt_hex, digest_hex


def verify_recovery_code(
    candidate_code: str,
    salt_hex: str,
    stored_hash_hex: str,
    pepper: bytes,
) -> bool:
    """
    Xác minh mã khôi phục theo thời gian hằng (constant-time) bằng hmac.compare_digest
    để chống tấn công kênh phụ thời gian (Timing Attack).
    """
    _, candidate_hash = hash_recovery_code(candidate_code, pepper=pepper, salt_hex=salt_hex)
    return hmac.compare_digest(candidate_hash, stored_hash_hex)


def generate_session_token() -> str:
    """Sinh session token 256-bit bằng CSPRNG."""
    return secrets.token_urlsafe(32)


def hash_session_token(token: str) -> str:
    """Băm SHA-256 cho session token trước khi lưu vào CSDL."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def generate_batch_id() -> str:
    """Sinh mã định danh lô (batch_id) ngẫu nhiên bằng CSPRNG."""
    return secrets.token_hex(8)
