@echo off
chcp 65001 >nul
cd /d "%~dp0"
echo ============================================================
echo   HE THONG QUAN LY MA KHOI PHUC TAI KHOAN MOT LAN
echo   Mo trinh duyet tai: http://127.0.0.1:8000
echo   Nhan Ctrl + C de dung server.
echo ============================================================
".venv\Scripts\uvicorn.exe" app.main:app --host 127.0.0.1 --port 8000 --reload
pause
