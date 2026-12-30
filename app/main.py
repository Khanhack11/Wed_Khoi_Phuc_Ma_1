from __future__ import annotations

from pathlib import Path
from typing import Optional

from fastapi import FastAPI, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from .config import (
    BASE_DIR,
    DEFAULT_DB_PATH,
    MAX_FAILED_RECOVERY_ATTEMPTS,
    RECOVERY_CODE_COUNT,
    RECOVERY_CODE_TTL_DAYS,
    get_server_pepper,
)
from .crypto import calculate_entropy_bits
from .database import Database
from .service import RecoveryService, ServiceError

STATIC_DIR = BASE_DIR / "static"


class RegisterRequest(BaseModel):
    username: str = Field(..., min_length=3, max_length=32)
    email: str = Field(..., min_length=5, max_length=120)
    password: str = Field(..., min_length=8, max_length=128)


class LoginRequest(BaseModel):
    identifier: str = Field(..., min_length=1, max_length=120)
    password: str = Field(..., min_length=1, max_length=128)


class GenerateCodesRequest(BaseModel):
    count: int = Field(default=RECOVERY_CODE_COUNT, ge=4, le=16)
    ttl_days: int = Field(default=RECOVERY_CODE_TTL_DAYS, ge=1, le=365)


class RegenerateCodesRequest(BaseModel):
    current_password: str = Field(..., min_length=1, max_length=128)
    count: int = Field(default=RECOVERY_CODE_COUNT, ge=4, le=16)
    ttl_days: int = Field(default=RECOVERY_CODE_TTL_DAYS, ge=1, le=365)


class RevokeCodesRequest(BaseModel):
    current_password: str = Field(..., min_length=1, max_length=128)


class VerifyRecoveryRequest(BaseModel):
    identifier: str = Field(..., min_length=1, max_length=120)
    code: str = Field(..., min_length=1, max_length=64)


class ResetPasswordRequest(BaseModel):
    new_password: str = Field(..., min_length=8, max_length=128)
    recovery_token: Optional[str] = None


def _client_ip(request: Request) -> str:
    if request.client and request.client.host:
        return request.client.host
    return "127.0.0.1"


def create_app(
    db_path: Path = DEFAULT_DB_PATH,
    pepper: Optional[bytes] = None,
) -> FastAPI:
    app = FastAPI(
        title="Hệ thống Quản lý Mã Khôi phục Tài khoản Sử dụng Một lần",
        description="Hệ thống quản lý mã khôi phục tài khoản sử dụng một lần (CSPRNG 80-bit, HMAC-SHA256, Argon2id)",
        version="1.0.0",
    )

    db = Database(db_path=db_path)
    server_pepper = pepper if pepper is not None else get_server_pepper()
    service = RecoveryService(db=db, pepper=server_pepper)
    app.state.db = db
    app.state.service = service

    @app.exception_handler(ServiceError)
    async def handle_service_error(_request: Request, exc: ServiceError) -> JSONResponse:
        payload = {"detail": exc.message, **exc.extra}
        return JSONResponse(status_code=exc.status_code, content=payload)

    @app.exception_handler(RequestValidationError)
    async def handle_validation_error(_request: Request, _exc: RequestValidationError) -> JSONResponse:
        return JSONResponse(
            status_code=422,
            content={"detail": "Dữ liệu đầu vào không hợp lệ hoặc thiếu trường bắt buộc. Vui lòng kiểm tra lại."},
        )

    @app.middleware("http")
    async def add_security_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        return response

    if STATIC_DIR.exists():
        app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    @app.get("/", include_in_schema=False)
    async def serve_index():
        return FileResponse(
            str(STATIC_DIR / "index.html"),
            headers={
                "Cache-Control": "no-store, no-cache, must-revalidate, max-age=0",
                "Pragma": "no-cache",
            },
        )

    @app.get("/api/health")
    async def health():
        return {
            "status": "ok",
            "csprng": "Python secrets (OS CSPRNG: BCryptGenRandom / getrandom)",
            "entropy_bits": calculate_entropy_bits(),
            "recovery_hash_algorithm": "HMAC-SHA256 (per-code 128-bit salt + 256-bit pepper)",
            "password_hash_algorithm": "Argon2id (RFC 9106)",
            "max_failed_attempts": MAX_FAILED_RECOVERY_ATTEMPTS,
        }

    # --- Auth endpoints ---
    @app.post("/api/auth/register", status_code=201)
    async def register(payload: RegisterRequest, request: Request, response: Response):
        res = service.register_user(
            username=payload.username,
            email=payload.email,
            password=payload.password,
            ip_address=_client_ip(request),
        )
        response.set_cookie(
            key="session_token",
            value=res["token"],
            httponly=True,
            samesite="lax",
            path="/",
        )
        return {
            "message": "Đăng ký tài khoản thành công.",
            "user": {"id": res["user_id"], "username": res["username"], "email": res["email"]},
        }

    @app.post("/api/auth/login")
    async def login(payload: LoginRequest, request: Request, response: Response):
        res = service.login_user(
            identifier=payload.identifier,
            password=payload.password,
            ip_address=_client_ip(request),
        )
        response.set_cookie(
            key="session_token",
            value=res["token"],
            httponly=True,
            samesite="lax",
            path="/",
        )
        return {
            "message": "Đăng nhập thành công.",
            "user": {"id": res["user_id"], "username": res["username"], "email": res["email"]},
        }

    @app.post("/api/auth/logout")
    async def logout(request: Request, response: Response):
        token = request.cookies.get("session_token")
        if token:
            service.logout_session(token, ip_address=_client_ip(request))
        response.delete_cookie("session_token", path="/")
        response.delete_cookie("recovery_token", path="/")
        return {"message": "Đã đăng xuất."}

    @app.get("/api/auth/me")
    async def me(request: Request):
        user = service.get_session_user(request.cookies.get("session_token"), required_purpose="auth")
        return {
            "user": {
                "id": user["user_id"],
                "username": user["username"],
                "email": user["email"],
                "created_at": user["created_at"],
            }
        }

    # --- Recovery code management endpoints ---
    @app.get("/api/recovery-codes")
    async def list_recovery_codes(request: Request, response: Response):
        user = service.get_session_user(request.cookies.get("session_token"), required_purpose="auth")
        response.headers["Cache-Control"] = "no-store"
        return service.get_recovery_codes_metadata(user["user_id"])

    @app.post("/api/recovery-codes/generate", status_code=201)
    async def generate_codes(payload: GenerateCodesRequest, request: Request, response: Response):
        user = service.get_session_user(request.cookies.get("session_token"), required_purpose="auth")
        response.headers["Cache-Control"] = "no-store"
        return service.generate_initial_codes(
            user_id=user["user_id"],
            ip_address=_client_ip(request),
            count=payload.count,
            ttl_days=payload.ttl_days,
        )

    @app.post("/api/recovery-codes/regenerate")
    async def regenerate_codes(payload: RegenerateCodesRequest, request: Request, response: Response):
        user = service.get_session_user(request.cookies.get("session_token"), required_purpose="auth")
        response.headers["Cache-Control"] = "no-store"
        return service.revoke_and_regenerate_codes(
            user_id=user["user_id"],
            current_password=payload.current_password,
            ip_address=_client_ip(request),
            count=payload.count,
            ttl_days=payload.ttl_days,
        )

    @app.post("/api/recovery-codes/revoke")
    async def revoke_codes(payload: RevokeCodesRequest, request: Request):
        user = service.get_session_user(request.cookies.get("session_token"), required_purpose="auth")
        return service.revoke_all_codes(
            user_id=user["user_id"],
            current_password=payload.current_password,
            ip_address=_client_ip(request),
        )

    # --- Account recovery endpoints ---
    @app.post("/api/recovery/verify")
    async def verify_recovery(payload: VerifyRecoveryRequest, request: Request, response: Response):
        response.headers["Cache-Control"] = "no-store"
        res = service.verify_and_consume_recovery_code(
            identifier=payload.identifier,
            raw_code=payload.code,
            ip_address=_client_ip(request),
        )
        response.set_cookie(
            key="recovery_token",
            value=res["recovery_token"],
            httponly=True,
            samesite="lax",
            path="/",
        )
        return res

    @app.post("/api/recovery/reset-password")
    async def reset_password(payload: ResetPasswordRequest, request: Request, response: Response):
        token = payload.recovery_token or request.cookies.get("recovery_token")
        res = service.reset_password_with_recovery_token(
            recovery_token=token or "",
            new_password=payload.new_password,
            ip_address=_client_ip(request),
        )
        response.delete_cookie("recovery_token", path="/")
        response.set_cookie(
            key="session_token",
            value=res["token"],
            httponly=True,
            samesite="lax",
            path="/",
        )
        return {
            "message": res["message"],
            "username": res["username"],
        }

    # --- Audit logs ---
    @app.get("/api/audit-logs")
    async def audit_logs(request: Request):
        user = service.get_session_user(request.cookies.get("session_token"), required_purpose="auth")
        return {"logs": service.get_audit_logs(user["user_id"])}

    return app


app = create_app()
