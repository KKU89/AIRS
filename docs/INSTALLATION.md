# Windows Local Installation & Startup Guide

## Prerequisites
- Python 3.11+ (or `uv`)
- PostgreSQL 16 (local PostgreSQL service, Docker PostgreSQL container, or Neon PostgreSQL connection string)

## 1. Environment Setup (PowerShell)
```powershell
cd C:\Users\krishnakant\OneDrive\Desktop\AIRS
uv venv backend\.venv --python 3.11
uv pip install --python backend\.venv\Scripts\python.exe -r backend\requirements.txt
```

## 2. Configure `backend\.env`
Copy `backend\.env.example` to `backend\.env` and fill in your credentials:
```powershell
Copy-Item backend\.env.example backend\.env
```
Edit `backend\.env`:
- `SECRET_KEY` and `JWT_SECRET_KEY` (32+ random characters)
- `DATABASE_URL=postgresql://postgres:YOUR_PASSWORD@localhost:5432/airs_db` (or your Neon PostgreSQL URL)
- `ABUSEIPDB_API_KEY=...`
- `TELEGRAM_BOT_TOKEN=...`
- `TELEGRAM_CHAT_ID=...`
- `RESPONSE_MODE=simulation`

## 3. Database Creation, Migrations & Seed
Ensure PostgreSQL is running and database `airs_db` exists, then run:
```powershell
backend\.venv\Scripts\flask.exe --app backend\app.py db migrate -m "Initial AIRS schema"
backend\.venv\Scripts\flask.exe --app backend\app.py db upgrade
backend\.venv\Scripts\python.exe scripts\seed_db.py
backend\.venv\Scripts\python.exe scripts\create_admin.py
```

## 4. Start Backend Server (Terminal 1)
```powershell
backend\.venv\Scripts\python.exe backend\app.py
```
Verify: Open `http://127.0.0.1:5000/api/health`.

## 5. Start Frontend Server (Terminal 2)
```powershell
backend\.venv\Scripts\python.exe -m http.server 5500 --directory frontend
```
Open `http://127.0.0.1:5500/login.html`.

## 6. Run Automated Tests
```powershell
backend\.venv\Scripts\python.exe -m pytest tests\ -v
```
