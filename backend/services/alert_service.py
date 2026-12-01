import random

from database import db
from engine.rule_engine import classify_alert
from models import Alert, User
from services.audit_service import log_audit_event
from services.notification_service import dispatch_notification, get_notification_preferences
from utils.id_generator import generate_uid
from utils.validators import (
    ALERT_TYPE_LABELS,
    VALID_ALERT_SOURCES,
    normalize_alert_type,
    validate_host_identifier,
    validate_ip_address,
)

DEMO_SCENARIOS = [
    {
        "alert_type": "brute_force",
        "source_ip": "185.220.101.42",
        "destination_ip": "10.0.10.22",
        "host_identifier": "AUTH-GW-01",
        "attempt_count": 14,
        "description": "Simulated SSH brute force burst against authentication gateway from suspicious exit node.",
    },
    {
        "alert_type": "multiple_failed_login",
        "source_ip": "45.155.205.91",
        "destination_ip": "10.0.10.15",
        "host_identifier": "WEB-SRV-01",
        "attempt_count": 7,
        "description": "Simulated repeated admin portal login failures exceeding High threshold.",
    },
    {
        "alert_type": "port_scan",
        "source_ip": "91.240.118.172",
        "destination_ip": "10.0.20.10",
        "host_identifier": "DB-CORE-01",
        "attempt_count": 12,
        "description": "Simulated SYN port sweep across database service ports (3306, 5432, 6379).",
    },
    {
        "alert_type": "malware_detection",
        "source_ip": "198.51.100.77",
        "destination_ip": "10.0.30.44",
        "host_identifier": "FIN-WS-04",
        "attempt_count": 3,
        "description": "Simulated anomalous outbound C2 beacon signature detected on finance workstation.",
    },
    {
        "alert_type": "multiple_failed_login",
        "source_ip": "203.0.113.19",
        "destination_ip": "10.0.10.15",
        "host_identifier": "WEB-SRV-01",
        "attempt_count": 3,
        "description": "Simulated moderate failed login attempts on customer portal.",
    },
    {
        "alert_type": "suspicious_ip",
        "source_ip": "192.0.2.88",
        "destination_ip": "10.0.10.15",
        "host_identifier": "WEB-SRV-01",
        "attempt_count": 1,
        "description": "Simulated low-volume connection probe from unrecognized external IP.",
    },
]


def validate_and_create_alert(
    payload: dict,
    *,
    actor: User | None = None,
    default_source: str = "manual",
) -> tuple[dict | None, str | None, int]:
    """
    Validate incoming alert payload, classify severity via the rule engine,
    persist the alert, record audit logs, and trigger incident/notification workflows.
    Returns (result_dict, error_message, http_status).
    """
    alert_type = normalize_alert_type(payload.get("alert_type"))
    if not alert_type:
        return (
            None,
            "Invalid or missing alert_type. Must be one of: multiple_failed_login, brute_force, suspicious_ip, port_scan, unauthorized_access, malware_detection.",
            400,
        )

    ip_ok, normalized_src_ip, _ = validate_ip_address(payload.get("source_ip"))
    if not ip_ok or not normalized_src_ip:
        return None, "Invalid or missing source_ip (must be valid IPv4 or IPv6).", 400

    dest_ip = payload.get("destination_ip")
    normalized_dest_ip = None
    if dest_ip is not None and str(dest_ip).strip() != "":
        dest_ok, normalized_dest_ip, _ = validate_ip_address(str(dest_ip))
        if not dest_ok:
            return None, "Invalid destination_ip (must be valid IPv4 or IPv6).", 400

    host_identifier = payload.get("host_identifier")
    normalized_host = None
    if host_identifier is not None and str(host_identifier).strip() != "":
        host_ok, normalized_host = validate_host_identifier(str(host_identifier))
        if not host_ok:
            return None, "Invalid host_identifier format.", 400

    description = str(payload.get("description") or "").strip()
    if len(description) < 5:
        return None, "Description is required (minimum 5 characters).", 400

    try:
        attempt_count = int(payload.get("attempt_count", 1))
        if attempt_count < 1 or attempt_count > 100000:
            raise ValueError()
    except (TypeError, ValueError):
        return None, "attempt_count must be an integer between 1 and 100000.", 400

    source = str(payload.get("source") or default_source).strip().lower()
    if source not in VALID_ALERT_SOURCES:
        source = default_source

    is_demo = bool(payload.get("is_demo", source == "demo"))

    log_audit_event(
        "alert_received",
        f"Alert received ({alert_type}) from source IP {normalized_src_ip} via {source}.",
        actor=actor,
        target_type="alert_input",
        target_id=normalized_src_ip,
        details={"alert_type": alert_type, "attempt_count": attempt_count, "source": source},
    )

    severity, reason, breakdown = classify_alert(
        alert_type=alert_type,
        source_ip=normalized_src_ip,
        attempt_count=attempt_count,
    )

    alert = Alert(
        alert_uid=generate_uid("ALT"),
        alert_type=alert_type,
        source_ip=normalized_src_ip,
        destination_ip=normalized_dest_ip,
        host_identifier=normalized_host,
        attempt_count=attempt_count,
        description=description,
        source=source,
        severity=severity,
        classification_reason=reason,
        status="Validated",
        is_demo=is_demo,
        raw_payload=payload,
        submitted_by_id=actor.id if actor else None,
    )
    db.session.add(alert)
    db.session.flush()

    log_audit_event(
        "alert_validated",
        f"Alert {alert.alert_uid} validated successfully.",
        actor=actor,
        target_type="alert",
        target_id=alert.alert_uid,
    )
    log_audit_event(
        "severity_classified",
        f"Alert {alert.alert_uid} classified as {severity}: {reason}",
        actor=actor,
        target_type="alert",
        target_id=alert.alert_uid,
        details=breakdown,
    )

    prefs = get_notification_preferences()
    if severity == "Critical" and prefs.get("notify_critical_alert", True):
        dispatch_notification(
            event_type="critical_alert",
            title=f"Critical Alert: {ALERT_TYPE_LABELS.get(alert_type, alert_type)}",
            message=(
                f"Alert {alert.alert_uid} from {alert.source_ip} "
                f"(attempts={alert.attempt_count}) classified Critical. Reason: {reason}"
            ),
            severity="Critical",
            related_alert_id=alert.id,
            actor=actor,
        )

    incident_data = None
    response_actions_data = []

    # Hook for Phase 4 incident & automation pipeline (active once services/incident_service.py exists)
    try:
        from services.incident_service import process_alert_for_incident_and_response

        incident_obj, created_actions = process_alert_for_incident_and_response(alert, actor=actor)
        if incident_obj is not None:
            incident_data = incident_obj.to_dict()
        response_actions_data = [a.to_dict() for a in created_actions]
    except ImportError:
        pass

    db.session.commit()

    return (
        {
            "alert": alert.to_dict(),
            "classification": breakdown,
            "incident": incident_data,
            "response_actions": response_actions_data,
        },
        None,
        201,
    )


def generate_demo_alert_payload(scenario_index: int | None = None) -> dict:
    if scenario_index is not None and 0 <= scenario_index < len(DEMO_SCENARIOS):
        base = dict(DEMO_SCENARIOS[scenario_index])
    else:
        base = dict(random.choice(DEMO_SCENARIOS))
    base["source"] = "demo"
    base["is_demo"] = True
    return base
