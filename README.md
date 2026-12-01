# Automated Incident Response System (AIRS)

A complete, end-to-end cybersecurity Security Operations Center (SOC) web application for alert ingestion, rule-based severity classification, AbuseIPDB threat intelligence lookup, automated incident creation, administrator-approved response simulation, Telegram notifications, and append-only audit logging.

## Technology Stack
- **Frontend**: HTML5, CSS3, Vanilla JavaScript, Bootstrap 5, Chart.js
- **Backend**: Python 3.11, Flask, Flask-SQLAlchemy, Flask-Migrate, Flask-JWT-Extended, Flask-Bcrypt, Flask-CORS, Requests
- **Database**: PostgreSQL (Local PostgreSQL / Neon PostgreSQL)
- **External APIs (Strictly Two)**:
  1. **AbuseIPDB API v2** — IP reputation, abuse confidence score, ISP, country, usage type
  2. **Telegram Bot API** — Real-time critical alert, incident, approval, and response notifications
- **Deployment**: GitHub + Vercel (Frontend) + Render (Flask Backend) + Neon (PostgreSQL)

## Key Capabilities
- **RBAC & Auth**: Bcrypt password hashing, JWT Bearer auth with token revocation on logout, `admin` and `analyst` roles.
- **Configurable Rule Engine**: Severity classification (`Low`, `Medium`, `High`, `Critical`) combining attempt thresholds (`1-2`, `3-4`, `5-9`, `10+`), alert type, repeated source-IP activity, and AbuseIPDB reputation with human-readable classification reasons.
- **Incident Deduplication**: Automatically opens incidents for `High`/`Critical` alerts and merges repeated alerts for the same `(source_ip, alert_type)` into active incidents.
- **Response Simulation Engine**: `RESPONSE_MODE=simulation` by default. Supports `block_ip` and `isolate_host` with mandatory Admin approval, verification, and rollback.
- **Append-Only Audit Trail**: Tracks logins, alert ingestion/classification, threat checks, incident creation, approvals, executions, rollbacks, API failures, and configuration changes.

## Quick Links
- [Architecture](docs/ARCHITECTURE.md)
- [Database Schema](docs/DATABASE_SCHEMA.md)
- [API Documentation](docs/API_DOCUMENTATION.md)
- [Windows Installation Guide](docs/INSTALLATION.md)
- [Cloud Deployment Guide (GitHub, Neon, Render, Vercel)](docs/DEPLOYMENT.md)
- [SOC Demo Guide](docs/DEMO_GUIDE.md)
