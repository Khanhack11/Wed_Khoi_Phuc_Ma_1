from __future__ import annotations

import sqlite3
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.config import (
    MAX_FAILED_LOGIN_ATTEMPTS,
    MAX_FAILED_REAUTH_ATTEMPTS,
    MAX_FAILED_RECOVERY_ATTEMPTS,
    RECOVERY_ALPHABET,
    RECOVERY_CODE_LENGTH,
)
from app.crypto import calculate_entropy_bits, canonicalize_recovery_code, generate_recovery_codes
from app.main import create_app


@pytest.fixture()
def client(tmp_path: Path):
    db_path = tmp_path / "test_recovery.db"
    pepper = b"test-pepper-256bit-key-for-unit-tests-only-0123456789abcdef"
    app = create_app(db_path=db_path, pepper=pepper)
    with TestClient(app) as c:
        c.db_path = db_path  # type: ignore[attr-defined]
        yield c


def _register(client: TestClient, username: str, email: str, password: str = "StrongPass!2026"):
    res = client.post(
        "/api/auth/register",
        json={"username": username, "email": email, "password": password},
    )
    assert res.status_code == 201, res.text
    return res.json()


# ----------------------------------------------------------------------
# TC01: Yêu cầu 1, 2, 3, 4, 5 — Tài khoản, CSPRNG, hiển thị 1 lần, chỉ lưu hash
# ----------------------------------------------------------------------
def test_tc01_csprng_generation_onetime_display_and_hash_only_storage(client: TestClient):
    _register(client, "khanhdaica", "khanh@example.com")

    # Sinh bộ mã khôi phục lần đầu
    gen = client.post("/api/recovery-codes/generate", json={"count": 8, "ttl_days": 90})
    assert gen.status_code == 201
    assert gen.headers.get("cache-control") == "no-store"

    data = gen.json()
    codes = data["codes"]
    assert len(codes) == 8
    assert len(set(codes)) == 8  # Không trùng lặp
    assert data["entropy_bits"] == calculate_entropy_bits() == 80.0

    # Kiểm tra định dạng và bảng ký tự CSPRNG
    for code in codes:
        canon = canonicalize_recovery_code(code)
        assert len(canon) == RECOVERY_CODE_LENGTH
        assert all(ch in RECOVERY_ALPHABET for ch in canon)

    # Kiểm tra API danh sách KHÔNG trả về bản rõ (chỉ hiển thị 1 lần lúc tạo)
    listing = client.get("/api/recovery-codes")
    assert listing.status_code == 200
    listing_text = listing.text
    for code in codes:
        assert code not in listing_text
        assert canonicalize_recovery_code(code) not in listing_text

    # Kiểm tra trực tiếp file CSDL SQLite: tuyệt đối không lưu bản rõ ở bất kỳ bảng nào
    conn = sqlite3.connect(str(client.db_path))  # type: ignore[attr-defined]
    rows = conn.execute("SELECT code_salt, code_hash, status FROM recovery_codes").fetchall()
    logs = conn.execute("SELECT details FROM audit_logs").fetchall()
    conn.close()

    assert len(rows) == 8
    salts = {r[0] for r in rows}
    hashes = {r[1] for r in rows}
    assert len(salts) == 8  # Salt riêng biệt cho từng mã
    assert len(hashes) == 8

    db_dump = " ".join(str(r) for r in rows + logs)
    for code in codes:
        assert code not in db_dump
        assert canonicalize_recovery_code(code) not in db_dump


# ----------------------------------------------------------------------
# TC02: Yêu cầu 6, 7, 8 — Mã đúng được chấp nhận, vô hiệu hóa ngay & đặt lại mật khẩu
# ----------------------------------------------------------------------
def test_tc02_valid_code_succeeds_once_and_resets_password(client: TestClient):
    _register(client, "alice", "alice@example.com", "OldPassword!123")
    codes = client.post("/api/recovery-codes/generate", json={"count": 8}).json()["codes"]
    client.post("/api/auth/logout")

    # Nhập mã ở dạng chữ thường không dấu gạch vẫn chuẩn hóa và khớp đúng
    chosen_code = codes[0]
    normalized_input = chosen_code.replace("-", " ").lower()
    verify = client.post(
        "/api/recovery/verify",
        json={"identifier": "alice", "code": normalized_input},
    )
    assert verify.status_code == 200, verify.text
    vdata = verify.json()
    assert vdata["remaining_active_codes"] == 7
    assert vdata["recovery_token"]

    # Đặt lại mật khẩu mới bằng recovery_token
    reset = client.post(
        "/api/recovery/reset-password",
        json={"new_password": "NewPassword!999"},
    )
    assert reset.status_code == 200, reset.text

    # Đăng xuất và kiểm tra mật khẩu mới đăng nhập được, mật khẩu cũ bị từ chối
    client.post("/api/auth/logout")
    assert client.post(
        "/api/auth/login", json={"identifier": "alice", "password": "OldPassword!123"}
    ).status_code == 401
    assert client.post(
        "/api/auth/login", json={"identifier": "alice", "password": "NewPassword!999"}
    ).status_code == 200


# ----------------------------------------------------------------------
# TC03: Yêu cầu 10 — Mã sai bị từ chối
# ----------------------------------------------------------------------
def test_tc03_invalid_code_rejected(client: TestClient):
    _register(client, "bob", "bob@example.com")
    client.post("/api/recovery-codes/generate", json={"count": 8})
    client.post("/api/auth/logout")

    res = client.post(
        "/api/recovery/verify",
        json={"identifier": "bob", "code": "0000-0000-0000-0000"},
    )
    assert res.status_code == 401
    assert res.json()["reason"] == "code_invalid"
    assert res.json()["attempts_remaining"] == MAX_FAILED_RECOVERY_ATTEMPTS - 1


# ----------------------------------------------------------------------
# TC04: Yêu cầu 6 — Mã của tài khoản A KHÔNG thể dùng cho tài khoản B
# ----------------------------------------------------------------------
def test_tc04_cross_account_code_rejected(client: TestClient):
    _register(client, "userA", "a@example.com")
    codes_a = client.post("/api/recovery-codes/generate", json={"count": 8}).json()["codes"]
    client.post("/api/auth/logout")

    _register(client, "userB", "b@example.com")
    client.post("/api/recovery-codes/generate", json={"count": 8})
    client.post("/api/auth/logout")

    # Thử dùng mã hợp lệ của userA để khôi phục userB
    res = client.post(
        "/api/recovery/verify",
        json={"identifier": "userB", "code": codes_a[0]},
    )
    assert res.status_code == 401
    assert res.json()["reason"] == "code_invalid"


# ----------------------------------------------------------------------
# TC05: Yêu cầu 7, 8, 10 — Mã đã dùng KHÔNG thể dùng lại lần thứ 2
# ----------------------------------------------------------------------
def test_tc05_used_code_cannot_be_reused(client: TestClient):
    _register(client, "charlie", "charlie@example.com")
    codes = client.post("/api/recovery-codes/generate", json={"count": 8}).json()["codes"]
    client.post("/api/auth/logout")

    # Lần 1: thành công
    first = client.post("/api/recovery/verify", json={"identifier": "charlie", "code": codes[0]})
    assert first.status_code == 200

    # Lần 2: bị từ chối vì đã sử dụng
    second = client.post("/api/recovery/verify", json={"identifier": "charlie", "code": codes[0]})
    assert second.status_code == 401
    assert second.json()["reason"] == "code_used"


# ----------------------------------------------------------------------
# TC06: Chống Race Condition — 2 yêu cầu song song cùng 1 mã chỉ 1 lần thành công
# ----------------------------------------------------------------------
def test_tc06_concurrent_reuse_only_one_succeeds(tmp_path: Path):
    db_path = tmp_path / "race_test.db"
    pepper = b"race-pepper-key-0123456789abcdef0123456789abcdef"
    app = create_app(db_path=db_path, pepper=pepper)
    service = app.state.service

    reg = service.register_user("racer", "racer@example.com", "StrongPass!2026")
    codes = service.generate_initial_codes(reg["user_id"])["codes"]
    target_code = codes[0]

    def attempt(_):
        try:
            service.verify_and_consume_recovery_code("racer", target_code, "127.0.0.1")
            return "SUCCESS"
        except Exception:
            return "FAILED"

    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(attempt, range(4)))

    assert results.count("SUCCESS") == 1
    assert results.count("FAILED") == 3


# ----------------------------------------------------------------------
# TC07: Yêu cầu 7 — Mã hết hạn bị từ chối
# ----------------------------------------------------------------------
def test_tc07_expired_code_rejected(client: TestClient):
    _register(client, "dave", "dave@example.com")
    codes = client.post("/api/recovery-codes/generate", json={"count": 8}).json()["codes"]
    client.post("/api/auth/logout")

    # Mô phỏng mã đã hết hạn trong CSDL
    past_iso = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat()
    conn = sqlite3.connect(str(client.db_path))  # type: ignore[attr-defined]
    conn.execute("UPDATE recovery_codes SET expires_at = ?", (past_iso,))
    conn.commit()
    conn.close()

    res = client.post("/api/recovery/verify", json={"identifier": "dave", "code": codes[0]})
    assert res.status_code == 401
    assert res.json()["reason"] == "code_expired"


# ----------------------------------------------------------------------
# TC08: Yêu cầu 9 & 10 — Thu hồi và tái tạo yêu cầu xác thực lại; mã cũ bị vô hiệu hóa
# ----------------------------------------------------------------------
def test_tc08_reauth_revoke_and_regenerate_invalidates_old_codes(client: TestClient):
    _register(client, "eva", "eva@example.com", "EvaSecret!2026")
    old_codes = client.post("/api/recovery-codes/generate", json={"count": 8}).json()["codes"]

    # Không thể gọi generate lần 2 khi đang có mã active
    dup = client.post("/api/recovery-codes/generate", json={"count": 8})
    assert dup.status_code == 409

    # Tái tạo với mật khẩu xác thực lại SAI -> bị từ chối (401)
    bad_reauth = client.post(
        "/api/recovery-codes/regenerate",
        json={"current_password": "WrongPassword!", "count": 8},
    )
    assert bad_reauth.status_code == 401

    # Tái tạo với mật khẩu xác thực lại ĐÚNG -> thu hồi 8 mã cũ, cấp 8 mã mới
    ok_regen = client.post(
        "/api/recovery-codes/regenerate",
        json={"current_password": "EvaSecret!2026", "count": 8},
    )
    assert ok_regen.status_code == 200
    regen_data = ok_regen.json()
    assert regen_data["revoked_previous_count"] == 8
    new_codes = regen_data["codes"]
    assert len(new_codes) == 8
    assert set(old_codes).isdisjoint(set(new_codes))

    client.post("/api/auth/logout")

    # Dùng mã cũ đã bị thu hồi -> bị từ chối với lý do code_revoked
    try_old = client.post("/api/recovery/verify", json={"identifier": "eva", "code": old_codes[0]})
    assert try_old.status_code == 401
    assert try_old.json()["reason"] == "code_revoked"

    # Dùng mã mới -> thành công
    try_new = client.post("/api/recovery/verify", json={"identifier": "eva", "code": new_codes[0]})
    assert try_new.status_code == 200


# ----------------------------------------------------------------------
# TC09: Yêu cầu 9 & 10 — Thử sai nhiều lần bị khóa tạm thời (HTTP 429)
# ----------------------------------------------------------------------
def test_tc09_rate_limiting_blocks_after_max_failed_attempts(client: TestClient):
    _register(client, "frank", "frank@example.com")
    valid_codes = client.post("/api/recovery-codes/generate", json={"count": 8}).json()["codes"]
    client.post("/api/auth/logout")

    # Thử sai đúng MAX_FAILED_RECOVERY_ATTEMPTS (5) lần
    for i in range(MAX_FAILED_RECOVERY_ATTEMPTS):
        res = client.post(
            "/api/recovery/verify",
            json={"identifier": "frank", "code": f"FFFF-FFFF-FFFF-000{i}"},
        )
        assert res.status_code == 401
        assert res.json()["attempts_remaining"] == MAX_FAILED_RECOVERY_ATTEMPTS - (i + 1)

    # Lần thứ 6: kể cả nhập MÃ ĐÚNG ngay lúc đang bị khóa cũng bị chặn HTTP 429!
    blocked = client.post(
        "/api/recovery/verify",
        json={"identifier": "frank", "code": valid_codes[0]},
    )
    assert blocked.status_code == 429
    assert blocked.json()["retry_after_seconds"] > 0

    # Đổi sang dùng email của cùng tài khoản cũng KHÔNG thể lách khóa!
    blocked_by_email = client.post(
        "/api/recovery/verify",
        json={"identifier": "frank@example.com", "code": valid_codes[0]},
    )
    assert blocked_by_email.status_code == 429


# ----------------------------------------------------------------------
# TC10: Kiểm tra chất lượng sinh mã CSPRNG (không trùng lặp trên mẫu lớn)
# ----------------------------------------------------------------------
def test_tc10_csprng_uniqueness_large_sample():
    sample = generate_recovery_codes(count=500)
    assert len(sample) == 500
    assert len(set(sample)) == 500
    assert calculate_entropy_bits() >= 80.0


# ----------------------------------------------------------------------
# TC11: Kiểm tra đầu vào sai định dạng trả HTTP 400 tiếng Việt & không trừ lượt thử
# ----------------------------------------------------------------------
def test_tc11_malformed_code_rejected_with_400_without_consuming_attempts(client: TestClient):
    _register(client, "grace", "grace@example.com")
    valid_codes = client.post("/api/recovery-codes/generate", json={"count": 8}).json()["codes"]
    client.post("/api/auth/logout")

    # Thử nhiều chuỗi sai định dạng (quá ngắn, ký tự đặc biệt, ký tự bị cấm I/L/O/U, quá dài)
    for bad in ["abc", "!!!!-????-####-$$$$", "IIII-LLLL-OOOO-UUUU", "AAAA-BBBB-CCCC-DDDD-EEEE"]:
        res = client.post("/api/recovery/verify", json={"identifier": "grace", "code": bad})
        assert res.status_code == 400, res.text
        assert res.json()["reason"] == "invalid_format"
        assert "Định dạng mã khôi phục không hợp lệ" in res.json()["detail"]

    # Sau các lần nhập sai định dạng, mã hợp lệ vẫn dùng được bình thường (chưa bị trừ lượt)
    ok = client.post("/api/recovery/verify", json={"identifier": "grace", "code": valid_codes[0]})
    assert ok.status_code == 200


# ----------------------------------------------------------------------
# TC12: Giới hạn lần thử đăng nhập (HTTP 429) & chống dò tài khoản qua thời gian
# ----------------------------------------------------------------------
def test_tc12_login_rate_limiting_and_constant_time(client: TestClient):
    import time

    _register(client, "heidi", "heidi@example.com", "HeidiPass!2026")
    client.post("/api/auth/logout")

    # Kiểm tra tài khoản không tồn tại vẫn thực hiện băm giả Argon2id (không trả về tức thì < 10ms)
    t0 = time.perf_counter()
    ghost = client.post("/api/auth/login", json={"identifier": "khong_ton_tai", "password": "SomePassword!1"})
    elapsed_ghost = time.perf_counter() - t0
    assert ghost.status_code == 401
    assert elapsed_ghost >= 0.015

    # Thử đăng nhập sai 5 lần liên tiếp -> lần thứ 6 bị khóa HTTP 429 kể cả nhập đúng mật khẩu
    for _ in range(MAX_FAILED_LOGIN_ATTEMPTS):
        r = client.post("/api/auth/login", json={"identifier": "heidi", "password": "WrongPassword!"})
        assert r.status_code == 401

    locked = client.post("/api/auth/login", json={"identifier": "heidi", "password": "HeidiPass!2026"})
    assert locked.status_code == 429
    assert locked.json()["retry_after_seconds"] > 0

    # Đổi sang email của cùng tài khoản cũng không lách được khóa đăng nhập
    locked_email = client.post("/api/auth/login", json={"identifier": "heidi@example.com", "password": "HeidiPass!2026"})
    assert locked_email.status_code == 429


# ----------------------------------------------------------------------
# TC13: Giới hạn lần thử xác thực lại mật khẩu (Re-authentication Rate Limit)
# ----------------------------------------------------------------------
def test_tc13_reauth_rate_limiting_blocks_after_max_failures(client: TestClient):
    _register(client, "ivan", "ivan@example.com", "IvanSecret!2026")
    client.post("/api/recovery-codes/generate", json={"count": 8})

    for _ in range(MAX_FAILED_REAUTH_ATTEMPTS):
        r = client.post("/api/recovery-codes/regenerate", json={"current_password": "WrongPassword!"})
        assert r.status_code == 401

    # Lần thứ 6 bị chặn HTTP 429 trên cả regenerate lẫn revoke dù nhập mật khẩu đúng
    blocked_regen = client.post("/api/recovery-codes/regenerate", json={"current_password": "IvanSecret!2026"})
    assert blocked_regen.status_code == 429

    blocked_revoke = client.post("/api/recovery-codes/revoke", json={"current_password": "IvanSecret!2026"})
    assert blocked_revoke.status_code == 429
