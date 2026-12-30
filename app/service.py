from __future__ import annotations

import re
import sqlite3
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from .config import (
    ATTEMPT_WINDOW_MINUTES,
    LOCKOUT_DURATION_MINUTES,
    MAX_FAILED_LOGIN_ATTEMPTS,
    MAX_FAILED_REAUTH_ATTEMPTS,
    MAX_FAILED_RECOVERY_ATTEMPTS,
    RECOVERY_CODE_COUNT,
    RECOVERY_CODE_TTL_DAYS,
    RECOVERY_SESSION_TTL_MINUTES,
    SESSION_TTL_HOURS,
)
from .crypto import (
    DUMMY_PASSWORD_HASH,
    calculate_entropy_bits,
    canonicalize_recovery_code,
    generate_batch_id,
    generate_recovery_codes,
    generate_session_token,
    hash_password,
    hash_recovery_code,
    hash_session_token,
    is_valid_recovery_code_format,
    verify_password,
    verify_recovery_code,
)
from .database import Database


class ServiceError(Exception):
    def __init__(self, message: str, status_code: int = 400, extra: Optional[Dict[str, Any]] = None) -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code
        self.extra = extra or {}


class AuthError(ServiceError):
    def __init__(self, message: str = "Xác thực thất bại.", status_code: int = 401) -> None:
        super().__init__(message, status_code=status_code)


class RateLimitError(ServiceError):
    def __init__(self, message: str, retry_after_seconds: int) -> None:
        super().__init__(
            message,
            status_code=429,
            extra={"retry_after_seconds": retry_after_seconds},
        )
        self.retry_after_seconds = retry_after_seconds


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def iso_format(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat()


def parse_iso(ts: str) -> datetime:
    return datetime.fromisoformat(ts)


class RecoveryService:
    """Nghiệp vụ cốt lõi quản lý tài khoản và mã khôi phục sử dụng một lần."""

    def __init__(self, db: Database, pepper: bytes) -> None:
        self.db = db
        self.pepper = pepper

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------
    def _log_event(
        self,
        conn: sqlite3.Connection,
        user_id: Optional[int],
        event_type: str,
        ip_address: str,
        details: str,
        now: Optional[datetime] = None,
    ) -> None:
        ts = iso_format(now or utc_now())
        conn.execute(
            """
            INSERT INTO audit_logs (user_id, event_type, ip_address, details, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (user_id, event_type, ip_address, details, ts),
        )

    def _create_session(
        self,
        conn: sqlite3.Connection,
        user_id: int,
        purpose: str,
        ttl: timedelta,
        now: Optional[datetime] = None,
    ) -> str:
        ts = now or utc_now()
        raw_token = generate_session_token()
        token_digest = hash_session_token(raw_token)
        conn.execute(
            """
            INSERT INTO sessions (user_id, token_hash, purpose, created_at, expires_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (user_id, token_digest, purpose, iso_format(ts), iso_format(ts + ttl)),
        )
        return raw_token

    # ------------------------------------------------------------------
    # 1. Quản lý tài khoản & đăng nhập
    # ------------------------------------------------------------------
    def register_user(
        self,
        username: str,
        email: str,
        password: str,
        ip_address: str = "127.0.0.1",
    ) -> Dict[str, Any]:
        username_clean = username.strip()
        email_clean = email.strip().lower()

        if not re.fullmatch(r"[A-Za-z0-9_.-]{3,32}", username_clean):
            raise ServiceError("Tên đăng nhập phải dài 3–32 ký tự (chữ, số, _, ., -).", 400)
        if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email_clean):
            raise ServiceError("Địa chỉ email không hợp lệ.", 400)
        if len(password) < 8:
            raise ServiceError("Mật khẩu phải có tối thiểu 8 ký tự.", 400)

        pw_hash = hash_password(password)
        now = utc_now()
        now_str = iso_format(now)

        with self.db.transaction() as conn:
            existing = conn.execute(
                "SELECT id FROM users WHERE username = ? OR email = ?",
                (username_clean, email_clean),
            ).fetchone()
            if existing:
                raise ServiceError("Tên đăng nhập hoặc email đã được sử dụng.", 409)

            cur = conn.execute(
                """
                INSERT INTO users (username, email, password_hash, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (username_clean, email_clean, pw_hash, now_str, now_str),
            )
            user_id = int(cur.lastrowid)
            token = self._create_session(
                conn, user_id, purpose="auth", ttl=timedelta(hours=SESSION_TTL_HOURS), now=now
            )
            self._log_event(
                conn, user_id, "USER_REGISTERED", ip_address, f"Đăng ký tài khoản '{username_clean}' thành công.", now
            )

        return {
            "user_id": user_id,
            "username": username_clean,
            "email": email_clean,
            "token": token,
        }

    def _check_auth_rate_limit(
        self,
        conn: sqlite3.Connection,
        action_type: str,
        identifier_key: str,
        now: datetime,
        max_attempts: int,
        user_id: Optional[int] = None,
    ) -> int:
        """Kiểm tra giới hạn lần thử sai cho đăng nhập (login) và xác thực lại (reauth)."""
        window_start = iso_format(now - timedelta(minutes=ATTEMPT_WINDOW_MINUTES))
        if user_id is not None:
            rows = conn.execute(
                """
                SELECT attempted_at
                FROM auth_attempts
                WHERE action_type = ? AND (user_id = ? OR identifier_key = ?)
                  AND success = 0 AND attempted_at >= ?
                ORDER BY attempted_at DESC
                """,
                (action_type, user_id, identifier_key, window_start),
            ).fetchall()
        else:
            rows = conn.execute(
                """
                SELECT attempted_at
                FROM auth_attempts
                WHERE action_type = ? AND identifier_key = ?
                  AND success = 0 AND attempted_at >= ?
                ORDER BY attempted_at DESC
                """,
                (action_type, identifier_key, window_start),
            ).fetchall()

        failed_count = len(rows)
        if failed_count >= max_attempts:
            latest_fail = parse_iso(rows[0]["attempted_at"])
            unlock_at = latest_fail + timedelta(minutes=LOCKOUT_DURATION_MINUTES)
            if unlock_at > now:
                retry_after = max(1, int((unlock_at - now).total_seconds()))
                label = "đăng nhập" if action_type == "login" else "xác thực lại mật khẩu"
                raise RateLimitError(
                    f"Chức năng {label} tạm thời bị khóa do nhập sai quá {max_attempts} lần. "
                    f"Vui lòng thử lại sau {retry_after} giây.",
                    retry_after_seconds=retry_after,
                )
        return failed_count

    def login_user(
        self,
        identifier: str,
        password: str,
        ip_address: str = "127.0.0.1",
    ) -> Dict[str, Any]:
        ident = identifier.strip()
        ident_key = ident.lower()
        now = utc_now()
        now_str = iso_format(now)

        pending_error: Optional[ServiceError] = None
        result: Optional[Dict[str, Any]] = None

        with self.db.transaction() as conn:
            user = conn.execute(
                "SELECT * FROM users WHERE username = ? OR email = ?",
                (ident, ident_key),
            ).fetchone()
            resolved_uid = int(user["id"]) if user else None

            try:
                self._check_auth_rate_limit(
                    conn, "login", ident_key, now, MAX_FAILED_LOGIN_ATTEMPTS, user_id=resolved_uid
                )
            except RateLimitError as exc:
                self._log_event(
                    conn,
                    resolved_uid,
                    "LOGIN_BLOCKED_RATE_LIMIT",
                    ip_address,
                    f"Chặn đăng nhập cho '{ident_key}' do vượt ngưỡng thử sai.",
                    now,
                )
                pending_error = exc
            else:
                if user:
                    pw_ok = verify_password(password, user["password_hash"])
                else:
                    # Thực hiện băm Argon2id giả lập để đồng nhất thời gian phản hồi (chống dò tài khoản)
                    verify_password(password, DUMMY_PASSWORD_HASH)
                    pw_ok = False

                if not pw_ok:
                    conn.execute(
                        """
                        INSERT INTO auth_attempts (user_id, action_type, identifier_key, ip_address, success, attempted_at)
                        VALUES (?, 'login', ?, ?, 0, ?)
                        """,
                        (resolved_uid, ident_key, ip_address, now_str),
                    )
                    if user:
                        self._log_event(
                            conn, resolved_uid, "LOGIN_FAILED", ip_address, "Đăng nhập thất bại: sai mật khẩu.", now
                        )
                    pending_error = AuthError("Tên đăng nhập/email hoặc mật khẩu không đúng.", 401)
                else:
                    assert user is not None and resolved_uid is not None
                    conn.execute(
                        """
                        INSERT INTO auth_attempts (user_id, action_type, identifier_key, ip_address, success, attempted_at)
                        VALUES (?, 'login', ?, ?, 1, ?)
                        """,
                        (resolved_uid, ident_key, ip_address, now_str),
                    )
                    token = self._create_session(
                        conn, resolved_uid, purpose="auth", ttl=timedelta(hours=SESSION_TTL_HOURS), now=now
                    )
                    self._log_event(conn, resolved_uid, "LOGIN_SUCCESS", ip_address, "Đăng nhập thành công.", now)
                    result = {
                        "user_id": resolved_uid,
                        "username": user["username"],
                        "email": user["email"],
                        "token": token,
                    }

        if pending_error is not None:
            raise pending_error
        assert result is not None
        return result

    def get_session_user(self, token: Optional[str], required_purpose: str = "auth") -> Dict[str, Any]:
        if not token:
            raise AuthError("Vui lòng đăng nhập để tiếp tục.", 401)

        token_digest = hash_session_token(token)
        now = utc_now()

        with self.db.transaction() as conn:
            row = conn.execute(
                """
                SELECT s.id AS session_id, s.purpose, s.expires_at, s.revoked_at,
                       u.id AS user_id, u.username, u.email, u.created_at
                FROM sessions s
                JOIN users u ON u.id = s.user_id
                WHERE s.token_hash = ?
                """,
                (token_digest,),
            ).fetchone()

            if not row or row["revoked_at"] is not None:
                raise AuthError("Phiên làm việc không hợp lệ hoặc đã đăng xuất.", 401)
            if row["purpose"] != required_purpose:
                raise AuthError("Phiên làm việc không đúng mục đích cho phép.", 403)
            if parse_iso(row["expires_at"]) <= now:
                raise AuthError("Phiên làm việc đã hết hạn. Vui lòng đăng nhập lại.", 401)

            return {
                "session_id": int(row["session_id"]),
                "user_id": int(row["user_id"]),
                "username": row["username"],
                "email": row["email"],
                "created_at": row["created_at"],
            }

    def logout_session(self, token: str, ip_address: str = "127.0.0.1") -> None:
        token_digest = hash_session_token(token)
        now = utc_now()
        with self.db.transaction() as conn:
            row = conn.execute(
                "SELECT id, user_id FROM sessions WHERE token_hash = ? AND revoked_at IS NULL",
                (token_digest,),
            ).fetchone()
            if row:
                conn.execute(
                    "UPDATE sessions SET revoked_at = ? WHERE id = ?",
                    (iso_format(now), int(row["id"])),
                )
                self._log_event(conn, int(row["user_id"]), "LOGOUT", ip_address, "Người dùng đã đăng xuất.", now)

    # ------------------------------------------------------------------
    # 2, 3, 4, 5, 9. Khởi tạo, Thu hồi và Tái tạo bộ mã khôi phục
    # ------------------------------------------------------------------
    def _insert_new_batch(
        self,
        conn: sqlite3.Connection,
        user_id: int,
        count: int,
        ttl_days: int,
        now: datetime,
    ) -> Dict[str, Any]:
        batch_id = generate_batch_id()
        plaintext_codes = generate_recovery_codes(count=count)
        expires_at = now + timedelta(days=ttl_days)
        now_str = iso_format(now)
        exp_str = iso_format(expires_at)

        for code in plaintext_codes:
            salt_hex, hash_hex = hash_recovery_code(code, pepper=self.pepper)
            conn.execute(
                """
                INSERT INTO recovery_codes (
                    user_id, batch_id, code_salt, code_hash, status, created_at, expires_at
                ) VALUES (?, ?, ?, ?, 'active', ?, ?)
                """,
                (user_id, batch_id, salt_hex, hash_hex, now_str, exp_str),
            )

        return {
            "batch_id": batch_id,
            "codes": plaintext_codes,  # CHỈ TRẢ VỀ ĐÚNG 1 LẦN TẠI ĐÂY
            "count": len(plaintext_codes),
            "entropy_bits": calculate_entropy_bits(),
            "created_at": now_str,
            "expires_at": exp_str,
            "warning": "Mã gốc chỉ hiển thị duy nhất một lần. Hệ thống chỉ lưu giá trị băm và không thể khôi phục lại bản rõ.",
        }

    def generate_initial_codes(
        self,
        user_id: int,
        ip_address: str = "127.0.0.1",
        count: int = RECOVERY_CODE_COUNT,
        ttl_days: int = RECOVERY_CODE_TTL_DAYS,
    ) -> Dict[str, Any]:
        """Khởi tạo bộ mã khôi phục lần đầu (khi tài khoản chưa có mã active)."""
        if not (4 <= count <= 16):
            raise ServiceError("Số lượng mã phải từ 4 đến 16.", 400)
        if ttl_days < 1 or ttl_days > 365:
            raise ServiceError("Thời hạn hiệu lực phải từ 1 đến 365 ngày.", 400)

        now = utc_now()
        with self.db.transaction() as conn:
            active_count = conn.execute(
                """
                SELECT COUNT(*) AS cnt FROM recovery_codes
                WHERE user_id = ? AND status = 'active' AND expires_at > ?
                """,
                (user_id, iso_format(now)),
            ).fetchone()["cnt"]

            if active_count > 0:
                raise ServiceError(
                    "Tài khoản đang có bộ mã còn hiệu lực. Vui lòng dùng chức năng Thu hồi & Tái tạo (yêu cầu xác thực lại mật khẩu).",
                    409,
                )

            result = self._insert_new_batch(conn, user_id, count, ttl_days, now)
            self._log_event(
                conn,
                user_id,
                "CODES_GENERATED",
                ip_address,
                f"Khởi tạo bộ {count} mã khôi phục (batch={result['batch_id']}, entropy={result['entropy_bits']} bit).",
                now,
            )
            return result

    def revoke_and_regenerate_codes(
        self,
        user_id: int,
        current_password: str,
        ip_address: str = "127.0.0.1",
        count: int = RECOVERY_CODE_COUNT,
        ttl_days: int = RECOVERY_CODE_TTL_DAYS,
    ) -> Dict[str, Any]:
        """Thu hồi toàn bộ mã cũ còn hoạt động và tái tạo bộ mã mới sau khi xác thực lại mật khẩu."""
        if not (4 <= count <= 16):
            raise ServiceError("Số lượng mã phải từ 4 đến 16.", 400)
        if ttl_days < 1 or ttl_days > 365:
            raise ServiceError("Thời hạn hiệu lực phải từ 1 đến 365 ngày.", 400)

        now = utc_now()
        now_str = iso_format(now)

        pending_error: Optional[ServiceError] = None
        result: Optional[Dict[str, Any]] = None
        reauth_key = f"uid:{user_id}"

        with self.db.transaction() as conn:
            try:
                self._check_auth_rate_limit(
                    conn, "reauth", reauth_key, now, MAX_FAILED_REAUTH_ATTEMPTS, user_id=user_id
                )
            except RateLimitError as exc:
                self._log_event(
                    conn,
                    user_id,
                    "REAUTH_BLOCKED_RATE_LIMIT",
                    ip_address,
                    "Chặn yêu cầu thu hồi/tái tạo bộ mã do xác thực lại sai quá số lần quy định.",
                    now,
                )
                pending_error = exc
            else:
                user = conn.execute("SELECT password_hash FROM users WHERE id = ?", (user_id,)).fetchone()
                if not user or not verify_password(current_password, user["password_hash"]):
                    conn.execute(
                        """
                        INSERT INTO auth_attempts (user_id, action_type, identifier_key, ip_address, success, attempted_at)
                        VALUES (?, 'reauth', ?, ?, 0, ?)
                        """,
                        (user_id, reauth_key, ip_address, now_str),
                    )
                    self._log_event(
                        conn,
                        user_id,
                        "REAUTH_FAILED",
                        ip_address,
                        "Xác thực lại thất bại khi yêu cầu thu hồi/tái tạo bộ mã khôi phục.",
                        now,
                    )
                    pending_error = AuthError("Mật khẩu xác thực lại không đúng.", 401)
                else:
                    conn.execute(
                        """
                        INSERT INTO auth_attempts (user_id, action_type, identifier_key, ip_address, success, attempted_at)
                        VALUES (?, 'reauth', ?, ?, 1, ?)
                        """,
                        (user_id, reauth_key, ip_address, now_str),
                    )
                    revoked_cur = conn.execute(
                        """
                        UPDATE recovery_codes
                        SET status = 'revoked', revoked_at = ?
                        WHERE user_id = ? AND status = 'active'
                        """,
                        (now_str, user_id),
                    )
                    revoked_count = revoked_cur.rowcount

                    result = self._insert_new_batch(conn, user_id, count, ttl_days, now)
                    result["revoked_previous_count"] = revoked_count

                    self._log_event(
                        conn,
                        user_id,
                        "CODES_REGENERATED",
                        ip_address,
                        f"Thu hồi {revoked_count} mã cũ và tái tạo {count} mã mới (batch={result['batch_id']}).",
                        now,
                    )

        if pending_error is not None:
            raise pending_error
        assert result is not None
        return result

    def revoke_all_codes(
        self,
        user_id: int,
        current_password: str,
        ip_address: str = "127.0.0.1",
    ) -> Dict[str, Any]:
        """Thu hồi toàn bộ mã khôi phục đang hoạt động sau khi xác thực lại mật khẩu."""
        now = utc_now()
        now_str = iso_format(now)

        pending_error: Optional[ServiceError] = None
        revoked_count = 0
        reauth_key = f"uid:{user_id}"

        with self.db.transaction() as conn:
            try:
                self._check_auth_rate_limit(
                    conn, "reauth", reauth_key, now, MAX_FAILED_REAUTH_ATTEMPTS, user_id=user_id
                )
            except RateLimitError as exc:
                self._log_event(
                    conn,
                    user_id,
                    "REAUTH_BLOCKED_RATE_LIMIT",
                    ip_address,
                    "Chặn yêu cầu thu hồi bộ mã do xác thực lại sai quá số lần quy định.",
                    now,
                )
                pending_error = exc
            else:
                user = conn.execute("SELECT password_hash FROM users WHERE id = ?", (user_id,)).fetchone()
                if not user or not verify_password(current_password, user["password_hash"]):
                    conn.execute(
                        """
                        INSERT INTO auth_attempts (user_id, action_type, identifier_key, ip_address, success, attempted_at)
                        VALUES (?, 'reauth', ?, ?, 0, ?)
                        """,
                        (user_id, reauth_key, ip_address, now_str),
                    )
                    self._log_event(
                        conn,
                        user_id,
                        "REAUTH_FAILED",
                        ip_address,
                        "Xác thực lại thất bại khi yêu cầu thu hồi bộ mã khôi phục.",
                        now,
                    )
                    pending_error = AuthError("Mật khẩu xác thực lại không đúng.", 401)
                else:
                    conn.execute(
                        """
                        INSERT INTO auth_attempts (user_id, action_type, identifier_key, ip_address, success, attempted_at)
                        VALUES (?, 'reauth', ?, ?, 1, ?)
                        """,
                        (user_id, reauth_key, ip_address, now_str),
                    )
                    revoked_cur = conn.execute(
                        """
                        UPDATE recovery_codes
                        SET status = 'revoked', revoked_at = ?
                        WHERE user_id = ? AND status = 'active'
                        """,
                        (now_str, user_id),
                    )
                    revoked_count = revoked_cur.rowcount

                    self._log_event(
                        conn,
                        user_id,
                        "CODES_REVOKED",
                        ip_address,
                        f"Đã thu hồi thủ công {revoked_count} mã khôi phục còn hoạt động.",
                        now,
                    )

        if pending_error is not None:
            raise pending_error
        return {"revoked_count": revoked_count}

    def get_recovery_codes_metadata(self, user_id: int) -> Dict[str, Any]:
        """Trả về siêu dữ liệu và giá trị băm rút gọn của các mã (TUYỆT ĐỐI không có bản rõ)."""
        now = utc_now()
        with self.db.transaction() as conn:
            rows = conn.execute(
                """
                SELECT id, batch_id, code_salt, code_hash, status, created_at, expires_at, used_at, revoked_at
                FROM recovery_codes
                WHERE user_id = ?
                ORDER BY id DESC
                """,
                (user_id,),
            ).fetchall()

        items: List[Dict[str, Any]] = []
        summary = {"active": 0, "used": 0, "revoked": 0, "expired": 0, "total": len(rows)}

        for r in rows:
            effective_status = r["status"]
            if effective_status == "active" and parse_iso(r["expires_at"]) <= now:
                effective_status = "expired"
            summary[effective_status] += 1

            items.append(
                {
                    "id": int(r["id"]),
                    "batch_id": r["batch_id"],
                    "salt_preview": r["code_salt"][:10] + "...",
                    "hash_preview": r["code_hash"][:16] + "..." + r["code_hash"][-8:],
                    "status": effective_status,
                    "created_at": r["created_at"],
                    "expires_at": r["expires_at"],
                    "used_at": r["used_at"],
                    "revoked_at": r["revoked_at"],
                }
            )

        return {
            "summary": summary,
            "entropy_bits": calculate_entropy_bits(),
            "algorithm": "HMAC-SHA256 (per-code 128-bit CSPRNG salt + 256-bit server pepper)",
            "items": items,
        }

    # ------------------------------------------------------------------
    # 6, 7, 8, 9. Xác minh mã, dùng 1 lần nguyên tử & giới hạn lần thử
    # ------------------------------------------------------------------
    def _check_rate_limit(
        self,
        conn: sqlite3.Connection,
        username_key: str,
        now: datetime,
        user_id: Optional[int] = None,
    ) -> int:
        """
        Kiểm tra số lần thử sai trong cửa sổ thời gian (ràng buộc theo cả user_id lẫn username_input
        để chống lách khóa bằng cách đổi qua lại giữa username và email).
        Trả về số lần sai hiện tại, hoặc ném RateLimitError nếu đang bị khóa.
        """
        window_start = iso_format(now - timedelta(minutes=ATTEMPT_WINDOW_MINUTES))
        if user_id is not None:
            failed_rows = conn.execute(
                """
                SELECT attempted_at
                FROM recovery_attempts
                WHERE (user_id = ? OR username_input = ?) AND success = 0 AND attempted_at >= ?
                ORDER BY attempted_at DESC
                """,
                (user_id, username_key, window_start),
            ).fetchall()
        else:
            failed_rows = conn.execute(
                """
                SELECT attempted_at
                FROM recovery_attempts
                WHERE username_input = ? AND success = 0 AND attempted_at >= ?
                ORDER BY attempted_at DESC
                """,
                (username_key, window_start),
            ).fetchall()

        failed_count = len(failed_rows)
        if failed_count >= MAX_FAILED_RECOVERY_ATTEMPTS:
            latest_fail = parse_iso(failed_rows[0]["attempted_at"])
            unlock_at = latest_fail + timedelta(minutes=LOCKOUT_DURATION_MINUTES)
            if unlock_at > now:
                retry_after = max(1, int((unlock_at - now).total_seconds()))
                raise RateLimitError(
                    f"Tài khoản tạm thời bị khóa khôi phục do nhập sai quá {MAX_FAILED_RECOVERY_ATTEMPTS} lần. "
                    f"Vui lòng thử lại sau {retry_after} giây.",
                    retry_after_seconds=retry_after,
                )
        return failed_count

    def verify_and_consume_recovery_code(
        self,
        identifier: str,
        raw_code: str,
        ip_address: str = "127.0.0.1",
    ) -> Dict[str, Any]:
        """
        Xác minh mã khôi phục:
        - Kiểm tra giới hạn lần thử (Rate Limit / Lockout).
        - Xác minh mã thuộc đúng tài khoản.
        - Chỉ chấp nhận mã chưa sử dụng (active) và còn hiệu lực (chưa hết hạn).
        - Đánh dấu đã sử dụng (used) bằng câu SQL nguyên tử (atomic UPDATE) chống Race Condition.
        """
        ident_clean = identifier.strip()
        username_key = ident_clean.lower()
        canonical_code = canonicalize_recovery_code(raw_code)
        now = utc_now()
        now_str = iso_format(now)

        if not ident_clean or not canonical_code:
            raise ServiceError("Vui lòng nhập đầy đủ tên đăng nhập/email và mã khôi phục.", 400)
        if not is_valid_recovery_code_format(raw_code):
            raise ServiceError(
                "Định dạng mã khôi phục không hợp lệ (yêu cầu đúng 16 ký tự Base32 dạng XXXX-XXXX-XXXX-XXXX, không chứa I, L, O, U).",
                status_code=400,
                extra={"reason": "invalid_format"},
            )

        pending_error: Optional[ServiceError] = None
        success_payload: Optional[Dict[str, Any]] = None

        with self.db.transaction() as conn:
            # Tìm tài khoản trước để áp dụng Rate Limit gắn chặt với user_id (chống đổi username <-> email)
            user = conn.execute(
                "SELECT id, username, email FROM users WHERE username = ? OR email = ?",
                (ident_clean, username_key),
            ).fetchone()
            resolved_user_id = int(user["id"]) if user else None

            # Bước 1: Kiểm tra khóa tạm thời (Rate Limit) TRƯỚC khi kiểm tra mã
            try:
                recent_failures = self._check_rate_limit(
                    conn, username_key, now, user_id=resolved_user_id
                )
            except RateLimitError as exc:
                self._log_event(
                    conn,
                    resolved_user_id,
                    "RECOVERY_BLOCKED_RATE_LIMIT",
                    ip_address,
                    f"Chặn yêu cầu khôi phục cho '{username_key}' do vượt ngưỡng thử sai.",
                    now,
                )
                pending_error = exc
            else:
                # Bước 2: Kiểm tra tài khoản tồn tại
                if not user:
                    conn.execute(
                        """
                        INSERT INTO recovery_attempts (user_id, username_input, ip_address, success, reason, attempted_at)
                        VALUES (NULL, ?, ?, 0, 'user_not_found', ?)
                        """,
                        (username_key, ip_address, now_str),
                    )
                    remaining = max(0, MAX_FAILED_RECOVERY_ATTEMPTS - (recent_failures + 1))
                    pending_error = ServiceError(
                        "Mã khôi phục không hợp lệ hoặc không thuộc tài khoản này.",
                        status_code=401,
                        extra={"reason": "code_invalid", "attempts_remaining": remaining},
                    )
                else:
                    user_id = int(user["id"])

                    # Bước 3: Lấy toàn bộ mã thuộc đúng user_id (Yêu cầu 6)
                    all_codes = conn.execute(
                        """
                        SELECT id, batch_id, code_salt, code_hash, status, expires_at
                        FROM recovery_codes
                        WHERE user_id = ?
                        """,
                        (user_id,),
                    ).fetchall()

                    matched_active: Optional[sqlite3.Row] = None
                    matched_inactive_reason: Optional[str] = None

                    # Duyệt hết danh sách với constant-time compare để tránh timing leak
                    for row in all_codes:
                        is_match = verify_recovery_code(
                            canonical_code,
                            salt_hex=row["code_salt"],
                            stored_hash_hex=row["code_hash"],
                            pepper=self.pepper,
                        )
                        if not is_match:
                            continue

                        if row["status"] == "active":
                            if parse_iso(row["expires_at"]) > now:
                                matched_active = row
                            else:
                                matched_inactive_reason = "code_expired"
                        elif row["status"] == "used":
                            matched_inactive_reason = "code_used"
                        elif row["status"] == "revoked":
                            matched_inactive_reason = "code_revoked"

                    # Bước 4: Nếu khớp mã active & còn hạn -> vô hiệu hóa nguyên tử ngay lập tức (Yêu cầu 7 & 8)
                    if matched_active is not None:
                        upd = conn.execute(
                            """
                            UPDATE recovery_codes
                            SET status = 'used', used_at = ?
                            WHERE id = ? AND user_id = ? AND status = 'active' AND expires_at > ?
                            """,
                            (now_str, int(matched_active["id"]), user_id, now_str),
                        )
                        if upd.rowcount == 1:
                            conn.execute(
                                """
                                INSERT INTO recovery_attempts (user_id, username_input, ip_address, success, reason, attempted_at)
                                VALUES (?, ?, ?, 1, 'ok', ?)
                                """,
                                (user_id, username_key, ip_address, now_str),
                            )
                            recovery_token = self._create_session(
                                conn,
                                user_id,
                                purpose="recovery",
                                ttl=timedelta(minutes=RECOVERY_SESSION_TTL_MINUTES),
                                now=now,
                            )
                            remaining_active = conn.execute(
                                """
                                SELECT COUNT(*) AS cnt FROM recovery_codes
                                WHERE user_id = ? AND status = 'active' AND expires_at > ?
                                """,
                                (user_id, now_str),
                            ).fetchone()["cnt"]

                            self._log_event(
                                conn,
                                user_id,
                                "RECOVERY_SUCCESS",
                                ip_address,
                                f"Khôi phục thành công bằng mã id={matched_active['id']} (batch={matched_active['batch_id']}). "
                                f"Còn lại {remaining_active} mã khả dụng.",
                                now,
                            )
                            success_payload = {
                                "message": "Xác minh mã khôi phục thành công! Mã đã được vô hiệu hóa vĩnh viễn. Vui lòng đặt lại mật khẩu mới.",
                                "username": user["username"],
                                "recovery_token": recovery_token,
                                "remaining_active_codes": int(remaining_active),
                            }
                        else:
                            matched_inactive_reason = "code_used_race"

                    if success_payload is None:
                        # Bước 5: Ghi nhận lần thử thất bại & thông báo an toàn (được commit trước khi raise!)
                        reason = matched_inactive_reason or "code_invalid"
                        conn.execute(
                            """
                            INSERT INTO recovery_attempts (user_id, username_input, ip_address, success, reason, attempted_at)
                            VALUES (?, ?, ?, 0, ?, ?)
                            """,
                            (user_id, username_key, ip_address, reason, now_str),
                        )
                        self._log_event(
                            conn,
                            user_id,
                            "RECOVERY_FAILED",
                            ip_address,
                            f"Khôi phục thất bại (lý do: {reason}).",
                            now,
                        )

                        remaining = max(0, MAX_FAILED_RECOVERY_ATTEMPTS - (recent_failures + 1))
                        reason_messages = {
                            "code_used": "Mã khôi phục này đã được sử dụng trước đó và không thể dùng lại.",
                            "code_used_race": "Mã khôi phục này vừa được sử dụng ở phiên khác.",
                            "code_revoked": "Mã khôi phục này đã bị thu hồi và không còn hiệu lực.",
                            "code_expired": "Mã khôi phục này đã hết hạn sử dụng.",
                            "code_invalid": "Mã khôi phục không hợp lệ hoặc không thuộc tài khoản này.",
                        }
                        pending_error = ServiceError(
                            reason_messages[reason],
                            status_code=401,
                            extra={"reason": reason, "attempts_remaining": remaining},
                        )

        if pending_error is not None:
            raise pending_error
        assert success_payload is not None
        return success_payload

    def reset_password_with_recovery_token(
        self,
        recovery_token: str,
        new_password: str,
        ip_address: str = "127.0.0.1",
    ) -> Dict[str, Any]:
        """Đặt lại mật khẩu mới sau khi đã xác minh thành công mã khôi phục."""
        if len(new_password) < 8:
            raise ServiceError("Mật khẩu mới phải có tối thiểu 8 ký tự.", 400)

        session_info = self.get_session_user(recovery_token, required_purpose="recovery")
        user_id = session_info["user_id"]
        now = utc_now()
        now_str = iso_format(now)
        new_pw_hash = hash_password(new_password)

        with self.db.transaction() as conn:
            conn.execute(
                "UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ?",
                (new_pw_hash, now_str, user_id),
            )
            # Thu hồi toàn bộ phiên cũ (bao gồm cả recovery session hiện tại)
            conn.execute(
                "UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL",
                (now_str, user_id),
            )
            # Cấp phiên đăng nhập bình thường mới
            auth_token = self._create_session(
                conn, user_id, purpose="auth", ttl=timedelta(hours=SESSION_TTL_HOURS), now=now
            )
            self._log_event(
                conn,
                user_id,
                "PASSWORD_RESET_VIA_RECOVERY",
                ip_address,
                "Đặt lại mật khẩu mới thành công sau khi khôi phục tài khoản.",
                now,
            )

        return {
            "message": "Đặt lại mật khẩu thành công! Bạn đã được đăng nhập vào tài khoản.",
            "username": session_info["username"],
            "token": auth_token,
        }

    def get_audit_logs(self, user_id: int, limit: int = 30) -> List[Dict[str, Any]]:
        with self.db.transaction() as conn:
            rows = conn.execute(
                """
                SELECT id, event_type, ip_address, details, created_at
                FROM audit_logs
                WHERE user_id = ?
                ORDER BY id DESC
                LIMIT ?
                """,
                (user_id, limit),
            ).fetchall()
        return [dict(r) for r in rows]
