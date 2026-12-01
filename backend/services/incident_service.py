from database import db
from engine.automation_engine import create_response_request
from engine.decision_engine import evaluate_policies_for_alert
from models import Alert, Incident, ResponseAction, User
from services.audit_service import log_audit_event
from services.notification_service import dispatch_notification, get_notification_preferences
from utils.id_generator import generate_uid
from utils.validators import ALERT_TYPE_LABELS, SEVERITY_ORDER


def process_alert_for_incident_and_response(
    alert: Alert, *, actor: User | None = None
) -> tuple[Incident | None, list[ResponseAction]]:
    """
    Create an incident for High/Critical alerts (deduplicating active incidents
    for the same source IP + alert type) and queue policy-matched response actions
    for administrator approval.
    """
    if alert.severity not in ("High", "Critical"):
        return None, []

    dedup_key = f"{alert.source_ip}:{alert.alert_type}"

    existing = (
        Incident.query.filter(
            Incident.dedup_key == dedup_key,
            ~Incident.status.in_(["Resolved", "Closed"]),
        )
        .order_by(Incident.created_at.desc())
        .first()
    )

    created_actions: list[ResponseAction] = []

    if existing:
        # Escalate severity if the new alert is higher
        if SEVERITY_ORDER.get(alert.severity, 1) > SEVERITY_ORDER.get(existing.severity, 1):
            existing.severity = alert.severity
        note_addition = f"[{alert.alert_uid}] Repeated {alert.severity} alert merged (attempts={alert.attempt_count})."
        existing.resolution_notes = (
            f"{existing.resolution_notes}\n{note_addition}"
            if existing.resolution_notes
            else note_addition
        )
        incident = existing
        log_audit_event(
            "incident_deduplicated",
            f"Linked alert {alert.alert_uid} to existing active incident {incident.incident_uid} (duplicate prevented).",
            actor=actor,
            target_type="incident",
            target_id=incident.incident_uid,
            details={"alert_uid": alert.alert_uid, "dedup_key": dedup_key},
        )
    else:
        label = ALERT_TYPE_LABELS.get(alert.alert_type, alert.alert_type)
        incident = Incident(
            incident_uid=generate_uid("INC"),
            related_alert_id=alert.id,
            title=f"{alert.severity}: {label} from {alert.source_ip}",
            description=(
                f"{alert.description}\n\nClassification Reason: {alert.classification_reason}"
            ),
            severity=alert.severity,
            source_ip=alert.source_ip,
            host_identifier=alert.host_identifier,
            assigned_analyst_id=actor.id if (actor and actor.role == "analyst") else None,
            status="Open",
            dedup_key=dedup_key,
        )
        db.session.add(incident)
        db.session.flush()

        log_audit_event(
            "incident_created",
            f"Incident {incident.incident_uid} automatically created for {alert.severity} alert {alert.alert_uid}.",
            actor=actor,
            target_type="incident",
            target_id=incident.incident_uid,
            details={"alert_uid": alert.alert_uid, "severity": alert.severity},
        )

        prefs = get_notification_preferences()
        if prefs.get("notify_high_incident", True):
            dispatch_notification(
                event_type="high_incident",
                title=f"{alert.severity} Incident Created: {incident.incident_uid}",
                message=(
                    f"{incident.title}. Source IP: {incident.source_ip}. "
                    f"Related Alert: {alert.alert_uid}."
                ),
                severity=alert.severity,
                related_alert_id=alert.id,
                related_incident_id=incident.id,
                actor=actor,
            )

    # Evaluate response policies
    recommendations = evaluate_policies_for_alert(alert)
    for rec in recommendations:
        action, _err = create_response_request(
            action_type=rec["action_type"],
            target=rec["target"],
            reason=rec["reason"],
            incident_id=incident.id,
            alert_id=alert.id,
            policy=rec["policy"],
            actor=actor,
            notify=True,
        )
        if action:
            created_actions.append(action)

    return incident, created_actions
