# Production Deployment Guide (GitHub, Neon, Render, Vercel)

## 1. Neon PostgreSQL Setup
1. Sign in to https://neon.tech and create a new project (`airs-prod`).
2. Copy the pooled/direct `DATABASE_URL` (`postgresql://USER:PASSWORD@HOST/neondb?sslmode=require`).

## 2. GitHub Repository Setup
```powershell
git init
git add .
git commit -m "Initial commit: Automated Incident Response System (AIRS)"
git branch -M main
git remote add origin https://github.com/<YOUR_USERNAME>/AIRS.git
git push -u origin main
```
Ensure `.env` and `backend/.env` are NOT tracked (`git status` must never list `backend/.env`).

## 3. Render Backend Deployment (Flask + Gunicorn)
1. Sign in to https://dashboard.render.com -> **New +** -> **Web Service** (or use `render.yaml` Blueprint).
2. Connect your GitHub `AIRS` repository.
3. Configure:
   - **Root Directory**: `backend`
   - **Runtime**: Python 3
   - **Build Command**: `pip install -r requirements.txt && flask --app app.py db upgrade`
   - **Start Command**: `gunicorn "app:create_app()" --bind 0.0.0.0:$PORT --workers 2 --timeout 60`
   - **Health Check Path**: `/api/health`
4. Add Environment Variables in Render:
   - `FLASK_ENV=production`
   - `SECRET_KEY=<strong-random-string>`
   - `JWT_SECRET_KEY=<strong-random-string>`
   - `DATABASE_URL=<neon-postgresql-url>`
   - `ABUSEIPDB_API_KEY=<your-key>`
   - `TELEGRAM_BOT_TOKEN=<your-bot-token>`
   - `TELEGRAM_CHAT_ID=<your-chat-id>`
   - `RESPONSE_MODE=simulation`
   - `CORS_ORIGINS=https://<your-vercel-domain>.vercel.app`
5. After deploy, open Render Shell and run once:
   ```bash
   python ../scripts/seed_db.py
   python ../scripts/create_admin.py
   ```

## 4. Vercel Frontend Deployment (HTML/CSS/JS)
1. Update `defaultProdApi` in `frontend/js/config.js` to your live Render URL (`https://<your-service>.onrender.com`), commit, and push.
2. In https://vercel.com/new, import your GitHub `AIRS` repository.
3. Set **Root Directory** to `frontend` and **Framework Preset** to `Other` (no build command needed; static files served directly).
4. Deploy and verify `https://<your-vercel-domain>.vercel.app/login.html`.
