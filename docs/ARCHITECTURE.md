# AIRS System Architecture

## Overview
AIRS follows a clean, layered architecture separating static frontend presentation, REST API routing, business services, decision/automation engines, action adapters, external API integrations, and PostgreSQL persistence.

```
[Browser: HTML/CSS/JS + Bootstrap 5 + Chart.js]
                     | HTTPS + JWT Bearer
                     v
[Flask REST API (backend/routes/*)]
        |                 |
        v                 v
[Services Layer]    [Rule / Decision / Automation Engines]
  - alert_service     - rule_engine.py
  - incident_service  - decision_engine.py
  - audit_service     - automation_engine.py
  - notification_svc        |
        |                   v
        |           [Action Adapters (Simulation Safe)]
        |             - ip_blocker.py
        |             - host_isolator.py
        |             - action_verifier.py
        v                   |
[External APIs (2 Only)]    v
  - integrations/abuseipdb.py
  - integrations/telegram.py
        |
        v
[PostgreSQL via Flask-SQLAlchemy & Flask-Migrate]
```

## Security & Safety Design
1. **No Secrets in Frontend**: All API keys (`ABUSEIPDB_API_KEY`, `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID`, `SECRET_KEY`, `JWT_SECRET_KEY`) reside solely in server environment variables.
2. **Simulation by Default**: `RESPONSE_MODE=simulation` prevents OS firewall/network mutations. Real execution requires explicit `RESPONSE_MODE=real` and `ALLOW_REAL_RESPONSE=true`.
3. **Append-Only Audit Logs**: `AuditLog` has SQLAlchemy `before_update` and `before_delete` guards raising `PermissionError`.
4. **Role-Based Access Control**: Analysts can investigate, submit alerts, check IPs, and request responses; Administrators approve/reject/execute/rollback actions, manage users, and edit policies/thresholds.
