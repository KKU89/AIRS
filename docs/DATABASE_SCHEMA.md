# AIRS Database Schema (PostgreSQL)

All tables are defined in `backend/models/` using Flask-SQLAlchemy and managed via Alembic (`backend/migrations/`).

## Core Tables

1. **`users`**: SOC user accounts (`id`, `username`, `email`, `password_hash`, `full_name`, `role` [`admin`|`analyst`], `is_active`, `last_login_at`, `created_at`, `updated_at`).
2. **`alerts`**: Ingested security alerts (`id`, `alert_uid`, `alert_type`, `source_ip`, `destination_ip`, `host_identifier`, `attempt_count`, `timestamp`, `description`, `source` [`manual`|`demo`|`api`], `severity`, `classification_reason`, `status`, `is_demo`, `raw_payload`, `submitted_by_id` FK -> `users.id`, `created_at`).
3. **`incidents`**: Escalated High/Critical security incidents (`id`, `incident_uid`, `related_alert_id` FK -> `alerts.id`, `title`, `description`, `severity`, `source_ip`, `host_identifier`, `timestamp`, `assigned_analyst_id` FK -> `users.id`, `status`, `resolution_notes`, `dedup_key`, `created_at`, `updated_at`).
4. **`threat_intelligence`**: AbuseIPDB IP lookup records (`id`, `ip_address`, `ip_version`, `abuse_confidence_score`, `country_code`, `country_name`, `isp`, `domain`, `usage_type`, `total_reports`, `num_distinct_users`, `last_reported_at`, `is_whitelisted`, `is_tor`, `source_mode` [`live_api`|`demo`|`error`], `is_demo`, `raw_response`, `error_message`, `checked_by_id` FK -> `users.id`, `checked_at`).
5. **`response_policies`**: Configurable decision rules (`id`, `name`, `description`, `alert_type`, `min_severity`, `action_type`, `require_admin_approval`, `auto_trigger`, `cooldown_minutes`, `is_enabled`, `created_by_id`, `created_at`, `updated_at`).
6. **`response_actions`**: Containment action lifecycle (`id`, `action_uid`, `incident_id` FK -> `incidents.id`, `alert_id` FK -> `alerts.id`, `policy_id` FK -> `response_policies.id`, `action_type`, `target`, `execution_mode`, `status`, `reason`, `verification_result`, `execution_details`, `requested_by_id`, `approved_by_id`, `approved_at`, `executed_at`, `rolled_back_at`, `rollback_reason`, `created_at`).
7. **`notifications`**: Dashboard & Telegram notification log (`id`, `notification_uid`, `event_type`, `title`, `message`, `severity`, `channel`, `telegram_sent`, `telegram_status`, `telegram_message_id`, `telegram_error`, `is_read`, `related_alert_id`, `related_incident_id`, `related_action_id`, `created_at`).
8. **`audit_logs`**: Append-only security audit trail (`id`, `event_type`, `actor_id`, `actor_username`, `actor_role`, `target_type`, `target_id`, `action`, `details`, `ip_address`, `status`, `created_at`).
9. **`blocked_ips`**: Simulated/authorized IP blocklist (`id`, `ip_address`, `reason`, `is_active`, `mode`, `response_action_id`, `incident_id`, `blocked_by_id`, `blocked_at`, `unblocked_at`, `unblocked_by_id`).
10. **`hosts`**: Monitored infrastructure hosts (`id`, `host_identifier`, `hostname`, `ip_address`, `os_type`, `department`, `isolation_status`, `isolation_mode`, `last_action_id`, `isolated_at`, `restored_at`, `created_at`, `updated_at`).

## Supporting Tables
- **`system_settings`**: Persistent JSON configuration for rule thresholds and notification triggers.
- **`revoked_tokens`**: JWT `jti` blocklist for secure logout invalidation.
