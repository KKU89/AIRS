from datetime import timedelta

from models import Alert, ResponseAction, ResponsePolicy
from utils.time_utils import utc_now
from utils.validators import SEVERITY_ORDER


def evaluate_policies_for_alert(alert: Alert) -> list[dict]:
    """
    Evaluate enabled ResponsePolicy records against an alert.
    Returns recommended response specifications respecting severity thresholds and cooldowns.
    """
    policies = ResponsePolicy.query.filter_by(is_enabled=True, auto_trigger=True).all()
    alert_rank = SEVERITY_ORDER.get(alert.severity, 1)
    recommendations: list[dict] = []

    for policy in policies:
        if policy.alert_type and policy.alert_type != alert.alert_type:
            continue

        min_rank = SEVERITY_ORDER.get(policy.min_severity, 3)
        if alert_rank < min_rank:
            continue

        if policy.action_type == "block_ip":
            target = alert.source_ip
        elif policy.action_type == "isolate_host":
            if not alert.host_identifier:
                continue
            target = alert.host_identifier
        else:
            continue

        # Check cooldown / duplicate pending or approved actions
        cooldown_start = utc_now() - timedelta(minutes=max(1, policy.cooldown_minutes))
        existing_active = ResponseAction.query.filter(
            ResponseAction.action_type == policy.action_type,
            ResponseAction.target == target,
            ResponseAction.status.in_(["Pending", "Approved", "Executing"]),
        ).first()
        if existing_active:
            continue

        recent_success = ResponseAction.query.filter(
            ResponseAction.action_type == policy.action_type,
            ResponseAction.target == target,
            ResponseAction.status == "Successful",
            ResponseAction.executed_at >= cooldown_start,
        ).first()
        if recent_success:
            continue

        recommendations.append(
            {
                "policy": policy,
                "action_type": policy.action_type,
                "target": target,
                "require_admin_approval": policy.require_admin_approval,
                "reason": (
                    f"Policy '{policy.name}' matched {alert.severity} {alert.alert_type} "
                    f"alert {alert.alert_uid}."
                ),
            }
        )

    return recommendations
