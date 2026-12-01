import pytest

from database import db
from models import (
    Alert,
    AuditLog,
    BlockedIP,
    Host,
    Incident,
    Notification,
    ResponseAction,
    ResponsePolicy,
    ThreatIntelligence,
)


def test_models_and_seed_exist(app, admin_user):
    assert ResponsePolicy.query.count() >= 6
    assert Host.query.count() >= 4

    alert = Alert(
        alert_uid="ALT-TEST-0001",
        alert_type="brute_force",
        source_ip="203.0.113.50",
        destination_ip="10.0.10.22",
        attempt_count=12,
        description="Test brute force alert",
        source="manual",
        severity="Critical",
        classification_reason="12 failed attempts >= 10 threshold",
        status="New",
        submitted_by_id=admin_user.id,
    )
    db.session.add(alert)
    db.session.flush()

    incident = Incident(
        incident_uid="INC-TEST-0001",
        related_alert_id=alert.id,
        title="Critical Brute Force Detected",
        description="Automated incident creation test",
        severity="Critical",
        source_ip="203.0.113.50",
        status="Open",
        assigned_analyst_id=admin_user.id,
    )
    db.session.add(incident)
    db.session.flush()

    action = ResponseAction(
        action_uid="RSP-TEST-0001",
        incident_id=incident.id,
        alert_id=alert.id,
        action_type="block_ip",
        target="203.0.113.50",
        execution_mode="simulation",
        status="Pending",
        reason="Policy triggered",
        requested_by_id=admin_user.id,
    )
    db.session.add(action)
    db.session.flush()

    blocked = BlockedIP(
        ip_address="203.0.113.50",
        reason="Test block",
        mode="simulation",
        response_action_id=action.id,
        incident_id=incident.id,
        blocked_by_id=admin_user.id,
    )
    ti = ThreatIntelligence(
        ip_address="203.0.113.50",
        ip_version=4,
        abuse_confidence_score=95,
        source_mode="demo",
        is_demo=True,
        checked_by_id=admin_user.id,
    )
    notif = Notification(
        notification_uid="NTF-TEST-0001",
        event_type="critical_alert",
        title="Critical Alert",
        message="Test notification",
        severity="Critical",
        related_alert_id=alert.id,
    )
    db.session.add_all([blocked, ti, notif])
    db.session.commit()

    assert alert.to_dict()["alert_uid"] == "ALT-TEST-0001"
    assert incident.to_dict()["related_alert_uid"] == "ALT-TEST-0001"
    assert action.to_dict()["is_simulated"] is True


def test_audit_log_is_append_only(app, admin_user):
    log = AuditLog(
        event_type="test_event",
        actor_id=admin_user.id,
        actor_username=admin_user.username,
        actor_role=admin_user.role,
        action="Initial audit log entry",
    )
    db.session.add(log)
    db.session.commit()

    log.action = "Tampered entry"
    with pytest.raises(PermissionError):
        db.session.commit()
    db.session.rollback()

    persisted = db.session.get(AuditLog, log.id)
    db.session.delete(persisted)
    with pytest.raises(PermissionError):
        db.session.commit()
    db.session.rollback()
