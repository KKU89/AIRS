from database import db
from models import Host, ResponsePolicy, SystemSetting


DEFAULT_RULE_THRESHOLDS = {
    "failed_login_low_max": 2,
    "failed_login_medium_max": 4,
    "failed_login_high_max": 9,
    "failed_login_critical_min": 10,
    "abuse_score_high_threshold": 50,
    "abuse_score_critical_threshold": 80,
    "repeat_activity_window_minutes": 60,
    "repeat_activity_escalation_count": 3,
}


def seed_defaults() -> dict:
    """Idempotently seed default response policies, sample monitored hosts, and rule settings."""
    created = {"policies": 0, "hosts": 0, "settings": 0}

    default_policies = [
        {
            "name": "Block High/Critical Brute Force IPs",
            "description": "Automatically propose an IP block when brute force or multiple failed login alerts reach High or Critical severity.",
            "alert_type": "brute_force",
            "min_severity": "High",
            "action_type": "block_ip",
            "require_admin_approval": True,
            "auto_trigger": True,
            "cooldown_minutes": 60,
            "is_enabled": True,
        },
        {
            "name": "Block High/Critical Failed Login Sources",
            "description": "Propose IP blocking for repeated failed login attempts classified as High or Critical.",
            "alert_type": "multiple_failed_login",
            "min_severity": "High",
            "action_type": "block_ip",
            "require_admin_approval": True,
            "auto_trigger": True,
            "cooldown_minutes": 60,
            "is_enabled": True,
        },
        {
            "name": "Block Malicious Suspicious IP Connections",
            "description": "Propose IP blocking for High or Critical suspicious IP connection alerts.",
            "alert_type": "suspicious_ip",
            "min_severity": "High",
            "action_type": "block_ip",
            "require_admin_approval": True,
            "auto_trigger": True,
            "cooldown_minutes": 60,
            "is_enabled": True,
        },
        {
            "name": "Block Port Scan Sources",
            "description": "Propose IP blocking for High or Critical port scanning activity.",
            "alert_type": "port_scan",
            "min_severity": "High",
            "action_type": "block_ip",
            "require_admin_approval": True,
            "auto_trigger": True,
            "cooldown_minutes": 60,
            "is_enabled": True,
        },
        {
            "name": "Isolate Host on Critical Malware Detection",
            "description": "Propose host isolation when malware detection reaches Critical severity.",
            "alert_type": "malware_detection",
            "min_severity": "Critical",
            "action_type": "isolate_host",
            "require_admin_approval": True,
            "auto_trigger": True,
            "cooldown_minutes": 30,
            "is_enabled": True,
        },
        {
            "name": "Block Unauthorized Access Sources",
            "description": "Propose IP blocking when unauthorized access alerts reach High or Critical severity.",
            "alert_type": "unauthorized_access",
            "min_severity": "High",
            "action_type": "block_ip",
            "require_admin_approval": True,
            "auto_trigger": True,
            "cooldown_minutes": 60,
            "is_enabled": True,
        },
    ]

    for policy_data in default_policies:
        if not ResponsePolicy.query.filter_by(name=policy_data["name"]).first():
            db.session.add(ResponsePolicy(**policy_data))
            created["policies"] += 1

    default_hosts = [
        {
            "host_identifier": "WEB-SRV-01",
            "hostname": "web-prod-01.internal",
            "ip_address": "10.0.10.15",
            "os_type": "Ubuntu 22.04 LTS",
            "department": "Production Web",
            "isolation_status": "normal",
        },
        {
            "host_identifier": "AUTH-GW-01",
            "hostname": "auth-gateway-01.internal",
            "ip_address": "10.0.10.22",
            "os_type": "Debian 12",
            "department": "Identity & Access",
            "isolation_status": "normal",
        },
        {
            "host_identifier": "DB-CORE-01",
            "hostname": "db-primary-01.internal",
            "ip_address": "10.0.20.10",
            "os_type": "RHEL 9",
            "department": "Core Database",
            "isolation_status": "normal",
        },
        {
            "host_identifier": "FIN-WS-04",
            "hostname": "finance-ws-04.corp",
            "ip_address": "10.0.30.44",
            "os_type": "Windows 11 Enterprise",
            "department": "Finance",
            "isolation_status": "normal",
        },
    ]

    for host_data in default_hosts:
        if not Host.query.filter_by(host_identifier=host_data["host_identifier"]).first():
            db.session.add(Host(**host_data))
            created["hosts"] += 1

    default_settings = [
        {
            "key": "rule_thresholds",
            "value": DEFAULT_RULE_THRESHOLDS,
            "description": "Configurable severity classification thresholds for the AIRS rule engine.",
        },
        {
            "key": "notification_preferences",
            "value": {
                "notify_critical_alert": True,
                "notify_high_incident": True,
                "notify_pending_approval": True,
                "notify_response_result": True,
            },
            "description": "Notification trigger toggles for dashboard and Telegram alerts.",
        },
    ]

    for setting_data in default_settings:
        if not SystemSetting.query.filter_by(key=setting_data["key"]).first():
            db.session.add(SystemSetting(**setting_data))
            created["settings"] += 1

    db.session.commit()
    return created
