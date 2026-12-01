# AIRS REST API Documentation

Base URL (Local): `http://127.0.0.1:5000`
All protected endpoints require `Authorization: Bearer <access_token>`.

## Health
- `GET /api/health` — Database connectivity & response mode status.

## Authentication
- `POST /api/auth/login` — Body: `{ "username": "...", "password": "..." }`. Returns `access_token` & `user`.
- `POST /api/auth/logout` — Revokes current JWT token.
- `GET /api/auth/me` — Returns authenticated user profile.
- `POST /api/auth/change-password` — Body: `{ "current_password", "new_password" }`.

## Dashboard
- `GET /api/dashboard/stats` — Real PostgreSQL metrics, 14-day alert timeline, severity distribution, incident status, response stats.

## Alerts
- `GET /api/alerts` — Query params: `page`, `per_page`, `severity`, `status`, `source`, `alert_type`, `search`.
- `POST /api/alerts` — Ingest & classify alert (`alert_type`, `source_ip`, `destination_ip`, `host_identifier`, `attempt_count`, `description`).
- `POST /api/alerts/demo` — Generate & classify a demo alert.
- `GET /api/alerts/<id>` — Full alert details, linked incidents, threat intel, response actions.
- `PATCH /api/alerts/<id>` — Update alert status.

## Incidents
- `GET /api/incidents` — Query params: `page`, `per_page`, `severity`, `status`, `search`.
- `GET /api/incidents/<id>` — Incident details, related alert, response actions, blocked IP/host state.
- `PATCH /api/incidents/<id>` — Update `status`, `assigned_analyst_id`, `resolution_notes`.

## Threat Intelligence (AbuseIPDB)
- `POST /api/threat/check` — Body: `{ "ip_address": "...", "allow_demo_fallback": false }`.
- `GET /api/threat/history` — Query params: `page`, `per_page`, `ip_address`, `source_mode`.

## Automated Responses
- `GET /api/responses` — Query params: `page`, `per_page`, `status`, `action_type`, `search`.
- `POST /api/responses` — Submit response request (`action_type`: `block_ip`|`isolate_host`, `target`, `reason`, `incident_id`, `alert_id`).
- `POST /api/responses/<id>/approve` — **Admin only**. Approve pending action.
- `POST /api/responses/<id>/reject` — **Admin only**. Reject pending action.
- `POST /api/responses/<id>/execute` — **Admin only**. Execute approved action (simulation by default).
- `POST /api/responses/<id>/rollback` — **Admin only**. Roll back successful action.

## Policies, Blocked IPs, Hosts
- `GET /api/policies`, `POST /api/policies` (Admin), `PATCH /api/policies/<id>` (Admin)
- `GET /api/blocked-ips`, `POST /api/blocked-ips/<id>/unblock` (Admin)
- `GET /api/hosts`, `POST /api/hosts` (Admin)

## Notifications, Audit Logs, Integrations, Users & Settings
- `GET /api/notifications`, `PATCH /api/notifications/<id>/read`, `POST /api/notifications/read-all`, `POST /api/notifications/test-telegram` (Admin)
- `GET /api/audit-logs` — Query params: `page`, `per_page`, `event_type`, `status`, `search`.
- `GET /api/integrations/status` — Masked status of AbuseIPDB & Telegram (`?verify=true` runs Telegram `getMe`).
- `GET /api/users`, `POST /api/users`, `PATCH /api/users/<id>` — **Admin only**.
- `GET /api/settings`, `PUT /api/settings/rule-thresholds` (Admin), `PUT /api/settings/notifications` (Admin).
