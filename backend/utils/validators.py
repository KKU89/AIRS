import ipaddress
import re

VALID_ALERT_TYPES = {
    "multiple_failed_login",
    "brute_force",
    "suspicious_ip",
    "port_scan",
    "unauthorized_access",
    "malware_detection",
}

ALERT_TYPE_LABELS = {
    "multiple_failed_login": "Multiple failed login attempts",
    "brute_force": "Brute force attempts",
    "suspicious_ip": "Suspicious IP connection",
    "port_scan": "Port scanning",
    "unauthorized_access": "Unauthorized access",
    "malware_detection": "Malware detection",
}

VALID_SEVERITIES = ("Low", "Medium", "High", "Critical")
SEVERITY_ORDER = {"Low": 1, "Medium": 2, "High": 3, "Critical": 4}

VALID_ALERT_SOURCES = {"manual", "demo", "api"}
VALID_ALERT_STATUSES = {"New", "Validated", "Investigating", "Resolved", "Dismissed"}
VALID_INCIDENT_STATUSES = {
    "Open",
    "Investigating",
    "Pending Approval",
    "Responding",
    "Resolved",
    "Closed",
}
VALID_RESPONSE_STATUSES = {
    "Pending",
    "Approved",
    "Rejected",
    "Executing",
    "Successful",
    "Failed",
    "Rolled Back",
}
VALID_ROLES = {"admin", "analyst"}

HOST_ID_REGEX = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{1,126}$")
EMAIL_REGEX = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")


def validate_ip_address(value: str | None) -> tuple[bool, str | None, int | None]:
    """Validate IPv4 or IPv6 address. Returns (is_valid, normalized_ip, ip_version)."""
    if not value or not isinstance(value, str):
        return False, None, None
    cleaned = value.strip()
    try:
        ip_obj = ipaddress.ip_address(cleaned)
        return True, str(ip_obj), ip_obj.version
    except ValueError:
        return False, None, None


def is_public_ip(value: str) -> bool:
    try:
        ip_obj = ipaddress.ip_address(value.strip())
        return not (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_reserved
            or ip_obj.is_unspecified
        )
    except ValueError:
        return False


def validate_host_identifier(value: str | None) -> tuple[bool, str | None]:
    if not value or not isinstance(value, str):
        return False, None
    cleaned = value.strip()
    if not HOST_ID_REGEX.match(cleaned):
        return False, None
    return True, cleaned


def normalize_alert_type(value: str | None) -> str | None:
    if not value or not isinstance(value, str):
        return None
    cleaned = value.strip().lower().replace("-", "_").replace(" ", "_")
    alias_map = {
        "multiple_failed_login_attempts": "multiple_failed_login",
        "failed_login": "multiple_failed_login",
        "brute_force_attempts": "brute_force",
        "bruteforce": "brute_force",
        "suspicious_ip_connection": "suspicious_ip",
        "port_scanning": "port_scan",
        "malware": "malware_detection",
    }
    normalized = alias_map.get(cleaned, cleaned)
    return normalized if normalized in VALID_ALERT_TYPES else None


def validate_email(value: str | None) -> bool:
    if not value or not isinstance(value, str):
        return False
    return bool(EMAIL_REGEX.match(value.strip()))
