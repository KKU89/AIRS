from datetime import timedelta

from flask import Blueprint, jsonify
from sqlalchemy import func

from database import db
from models import Alert, BlockedIP, Incident, Notification, ResponseAction
from utils.auth_decorators import require_auth
from utils.time_utils import utc_now

dashboard_bp = Blueprint("dashboard", __name__, url_prefix="/api/dashboard")


@dashboard_bp.get("/stats")
@require_auth
def get_dashboard_stats():
    total_alerts = Alert.query.count()
    severity_rows = (
        db.session.query(Alert.severity, func.count(Alert.id))
        .group_by(Alert.severity)
        .all()
    )
    severity_counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
    for sev, cnt in severity_rows:
        if sev in severity_counts:
            severity_counts[sev] = cnt

    active_incidents = Incident.query.filter(
        Incident.status.in_(["Open", "Investigating", "Pending Approval", "Responding"])
    ).count()

    incident_rows = (
        db.session.query(Incident.status, func.count(Incident.id))
        .group_by(Incident.status)
        .all()
    )
    incident_status_counts = {
        "Open": 0,
        "Investigating": 0,
        "Pending Approval": 0,
        "Responding": 0,
        "Resolved": 0,
        "Closed": 0,
    }
    for st, cnt in incident_rows:
        incident_status_counts[st] = cnt

    blocked_ips_count = BlockedIP.query.filter_by(is_active=True).count()
    successful_responses = ResponseAction.query.filter_by(status="Successful").count()
    pending_responses = ResponseAction.query.filter_by(status="Pending").count()

    response_rows = (
        db.session.query(ResponseAction.status, func.count(ResponseAction.id))
        .group_by(ResponseAction.status)
        .all()
    )
    response_status_counts = {
        "Pending": 0,
        "Approved": 0,
        "Rejected": 0,
        "Executing": 0,
        "Successful": 0,
        "Failed": 0,
        "Rolled Back": 0,
    }
    for st, cnt in response_rows:
        response_status_counts[st] = cnt

    # Alerts over time (last 14 days, UTC)
    today = utc_now().date()
    start_date = today - timedelta(days=13)
    timeline_map = {(start_date + timedelta(days=i)).isoformat(): 0 for i in range(14)}

    recent_alerts = Alert.query.filter(
        Alert.timestamp >= utc_now() - timedelta(days=14)
    ).all()
    for alert in recent_alerts:
        day_key = alert.timestamp.date().isoformat()
        if day_key in timeline_map:
            timeline_map[day_key] += 1

    unread_notifications = Notification.query.filter_by(is_read=False).count()

    latest_alerts = [
        a.to_dict()
        for a in Alert.query.order_by(Alert.timestamp.desc(), Alert.id.desc()).limit(5).all()
    ]
    latest_incidents = [
        inc.to_dict()
        for inc in Incident.query.order_by(Incident.timestamp.desc(), Incident.id.desc())
        .limit(5)
        .all()
    ]

    return jsonify(
        {
            "metrics": {
                "total_alerts": total_alerts,
                "critical_alerts": severity_counts["Critical"],
                "high_alerts": severity_counts["High"],
                "medium_alerts": severity_counts["Medium"],
                "low_alerts": severity_counts["Low"],
                "active_incidents": active_incidents,
                "blocked_ips": blocked_ips_count,
                "successful_responses": successful_responses,
                "pending_responses": pending_responses,
                "unread_notifications": unread_notifications,
            },
            "charts": {
                "alerts_by_severity": severity_counts,
                "alerts_over_time": {
                    "labels": list(timeline_map.keys()),
                    "counts": list(timeline_map.values()),
                },
                "incident_status": incident_status_counts,
                "response_stats": response_status_counts,
            },
            "recent_alerts": latest_alerts,
            "recent_incidents": latest_incidents,
        }
    )
