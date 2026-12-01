from datetime import timedelta

from database.seed import DEFAULT_RULE_THRESHOLDS
from models import Alert, SystemSetting, ThreatIntelligence
from utils.time_utils import utc_now
from utils.validators import ALERT_TYPE_LABELS, SEVERITY_ORDER, VALID_SEVERITIES


def get_rule_thresholds() -> dict:
    setting = SystemSetting.query.filter_by(key="rule_thresholds").first()
    merged = dict(DEFAULT_RULE_THRESHOLDS)
    if setting and isinstance(setting.value, dict):
        for k, v in setting.value.items():
            if k in merged and isinstance(v, (int, float)):
                merged[k] = int(v)
    return merged


def _step_up_severity(current: str, steps: int = 1) -> str:
    idx = VALID_SEVERITIES.index(current) if current in VALID_SEVERITIES else 0
    new_idx = min(len(VALID_SEVERITIES) - 1, idx + steps)
    return VALID_SEVERITIES[new_idx]


def classify_alert(
    *,
    alert_type: str,
    source_ip: str,
    attempt_count: int = 1,
    abuse_confidence_score: int | None = None,
) -> tuple[str, str, dict]:
    """
    Classify alert severity using configurable thresholds, alert type,
    IP reputation (if available), and repeated activity history.
    Never relies solely on an external API score.
    """
    thresholds = get_rule_thresholds()
    reasons: list[str] = []

    low_max = thresholds["failed_login_low_max"]
    med_max = thresholds["failed_login_medium_max"]
    high_max = thresholds["failed_login_high_max"]
    crit_min = thresholds["failed_login_critical_min"]

    # 1. Base classification by alert type and attempt count
    if alert_type in ("multiple_failed_login", "brute_force"):
        if attempt_count >= crit_min:
            severity = "Critical"
            reasons.append(
                f"{ALERT_TYPE_LABELS.get(alert_type, alert_type)}: {attempt_count} attempts (>= {crit_min} Critical threshold)"
            )
        elif attempt_count > med_max:
            severity = "High"
            reasons.append(
                f"{ALERT_TYPE_LABELS.get(alert_type, alert_type)}: {attempt_count} attempts ({med_max + 1}-{high_max} High threshold)"
            )
        elif attempt_count > low_max:
            severity = "Medium"
            reasons.append(
                f"{ALERT_TYPE_LABELS.get(alert_type, alert_type)}: {attempt_count} attempts ({low_max + 1}-{med_max} Medium threshold)"
            )
        else:
            severity = "Low"
            reasons.append(
                f"{ALERT_TYPE_LABELS.get(alert_type, alert_type)}: {attempt_count} attempts (1-{low_max} Low threshold)"
            )
    elif alert_type == "malware_detection":
        severity = "Critical" if attempt_count >= 2 else "High"
        reasons.append(
            f"Malware detection carries high intrinsic risk (base severity {severity}, count={attempt_count})"
        )
    elif alert_type == "unauthorized_access":
        severity = "Critical" if attempt_count >= 5 else "High"
        reasons.append(
            f"Unauthorized access alert classified at base severity {severity} (attempts={attempt_count})"
        )
    elif alert_type == "port_scan":
        if attempt_count >= crit_min:
            severity = "High"
        elif attempt_count >= 3:
            severity = "Medium"
        else:
            severity = "Low"
        reasons.append(
            f"Port scanning activity with {attempt_count} probe(s) -> base severity {severity}"
        )
    else:  # suspicious_ip or fallback
        if attempt_count >= crit_min:
            severity = "High"
        elif attempt_count >= 3:
            severity = "Medium"
        else:
            severity = "Low"
        reasons.append(
            f"Suspicious IP connection with {attempt_count} event(s) -> base severity {severity}"
        )

    # 2. Check recent repeated suspicious activity for the same source IP
    window_minutes = thresholds["repeat_activity_window_minutes"]
    repeat_threshold = thresholds["repeat_activity_escalation_count"]
    window_start = utc_now() - timedelta(minutes=window_minutes)
    recent_count = Alert.query.filter(
        Alert.source_ip == source_ip,
        Alert.timestamp >= window_start,
    ).count()

    if recent_count >= repeat_threshold and SEVERITY_ORDER[severity] < SEVERITY_ORDER["Critical"]:
        prev = severity
        severity = _step_up_severity(severity, 1)
        reasons.append(
            f"Escalated {prev} -> {severity} due to {recent_count} repeated alerts from {source_ip} within {window_minutes}m"
        )

    # 3. Incorporate AbuseIPDB reputation only as a corroborating signal (never sole factor)
    resolved_score = abuse_confidence_score
    if resolved_score is None:
        latest_ti = (
            ThreatIntelligence.query.filter_by(ip_address=source_ip)
            .order_by(ThreatIntelligence.checked_at.desc())
            .first()
        )
        if latest_ti is not None:
            resolved_score = latest_ti.abuse_confidence_score

    if resolved_score is not None:
        if (
            resolved_score >= thresholds["abuse_score_critical_threshold"]
            and SEVERITY_ORDER[severity] < SEVERITY_ORDER["Critical"]
        ):
            prev = severity
            severity = _step_up_severity(severity, 1)
            reasons.append(
                f"Corroborated by high IP abuse score ({resolved_score}/100 >= {thresholds['abuse_score_critical_threshold']}): escalated {prev} -> {severity}"
            )
        elif (
            resolved_score >= thresholds["abuse_score_high_threshold"]
            and SEVERITY_ORDER[severity] < SEVERITY_ORDER["High"]
        ):
            prev = severity
            severity = _step_up_severity(severity, 1)
            reasons.append(
                f"Corroborated by elevated IP abuse score ({resolved_score}/100 >= {thresholds['abuse_score_high_threshold']}): escalated {prev} -> {severity}"
            )
        else:
            reasons.append(f"Latest IP abuse confidence score observed: {resolved_score}/100")

    explanation = "; ".join(reasons)
    breakdown = {
        "alert_type": alert_type,
        "attempt_count": attempt_count,
        "recent_ip_alerts": recent_count,
        "abuse_confidence_score": resolved_score,
        "final_severity": severity,
        "reasons": reasons,
    }
    return severity, explanation, breakdown
