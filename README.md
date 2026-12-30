# Hệ thống Quản lý Mã Khôi phục Tài khoản Sử dụng Một lần

- **Học phần:** Mật mã học
- **Giảng viên hướng dẫn:** TS. Trịnh Minh Đức
- **Sinh viên thực hiện:** Nguyễn Quốc Khánh — MSV: `DTC245220042` — Lớp: `ATTT K23A`
- **Trường:** Trường Đại học Công nghệ Thông tin và Truyền thông Thái Nguyên (ICTU)
- **Công nghệ:** Python 3.13, FastAPI, SQLite (WAL), `argon2-cffi`, `secrets`, `hmac`, `hashlib`, `pytest`

---

## 1. Cấu trúc thư mục dự án

```text
D:\Mật Mã Học\
├── app/
│   ├── config.py          # Tham số mật mã (Crockford Base32, 80-bit entropy, Rate Limit, Pepper)
│   ├── crypto.py          # Lõi mật mã: CSPRNG (secrets), Argon2id, HMAC-SHA256 + Salt/Pepper, compare_digest
│   ├── database.py        # Khởi tạo CSDL SQLite (WAL, Foreign Key, Transaction)
│   ├── service.py         # Nghiệp vụ bảo mật: sinh mã, lưu hash, atomic one-time use, re-auth, rate limit, audit log
│   └── main.py            # FastAPI REST API + phục vụ giao diện web
├── static/
│   ├── index.html         # Giao diện đăng ký, đăng nhập, quản lý mã, khôi phục tài khoản & nhật ký bảo mật
│   ├── style.css          # Định dạng giao diện
│   └── app.js             # Xử lý tương tác phía trình duyệt
├── tests/
│   └── test_recovery_system.py       # 10 kịch bản kiểm thử tự động (Pytest)
├── data/                             # Tệp SQLite (recovery_system.db) và khóa Pepper (tự khởi tạo khi chạy)
├── requirements.txt                  # Danh sách thư viện Python
├── pytest.ini                        # Cấu hình Pytest
├── run.bat                           # Khởi động nhanh ứng dụng web trên Windows
├── test.bat                          # Chạy nhanh bộ 10 kịch bản kiểm thử tự động
├── ATTT K23A_Nguyễn Quốc Khánh.docx  # Báo cáo kết thúc học phần chuẩn mẫu ICTU
└── README.md                         # Hướng dẫn cài đặt và vận hành
```

---

## 2. Hướng dẫn cài đặt

Yêu cầu: **Python 3.10+** (đã kiểm thử trên Python 3.13).

```powershell
# 1. Khởi tạo môi trường ảo (nếu cài trên máy mới)
python -m venv .venv

# 2. Cài đặt thư viện cần thiết
.\.venv\Scripts\pip.exe install -r requirements.txt
```

---

## 3. Hướng dẫn chạy ứng dụng

Nhấn đúp tệp **`run.bat`** hoặc chạy lệnh:

```powershell
.\.venv\Scripts\uvicorn.exe app.main:app --host 127.0.0.1 --port 8000 --reload
```

Sau đó mở trình duyệt truy cập:
- Giao diện ứng dụng: **http://127.0.0.1:8000**
- Tài liệu API (Swagger UI): **http://127.0.0.1:8000/docs**

---

## 4. Hướng dẫn chạy kiểm thử tự động

Nhấn đúp tệp **`test.bat`** hoặc chạy lệnh:

```powershell
.\.venv\Scripts\pytest.exe -v
```

Kết quả đạt **13/13 kịch bản PASSED** (kiểm chứng đầy đủ mã đúng, mã sai, sai định dạng, mã khác tài khoản, mã đã dùng, tranh chấp song song Race Condition, mã hết hạn, mã bị thu hồi sau xác thực lại, khóa tạm thời HTTP 429 cho khôi phục/đăng nhập/xác thực lại, đồng nhất thời gian đăng nhập và chất lượng CSPRNG).
