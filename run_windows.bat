@echo off
REM MailForensics - one-click start for Windows
cd /d "%~dp0"
if not exist .venv (
  echo Creating virtual environment...
  python -m venv .venv || (echo Python 3.10+ is required. & pause & exit /b 1)
  call .venv\Scripts\activate
  pip install -r requirements.txt
) else (
  call .venv\Scripts\activate
)
echo Starting MailForensics on http://127.0.0.1:8000
python run.py
pause
