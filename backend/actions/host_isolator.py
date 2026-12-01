from database import db
from models import Host, ResponseAction, User
from utils.time_utils import utc_now
from utils.validators import validate_host_identifier


def execute_host_isolation(
    *,
    host_identifier: str,
    reason: str,
    mode: str,
    action: ResponseAction,
    actor: User | None = None,
    allow_real_response: bool = False,
) -> tuple[bool, dict]:
    valid, normalized_host = validate_host_identifier(host_identifier)
    if not valid or not normalized_host:
        return False, {"error": f"Invalid host identifier: {host_identifier}"}

    if mode == "real" and not allow_real_response:
        return False, {
            "error": "Real host isolation is disabled. Explicit ALLOW_REAL_RESPONSE authorization is required."
        }

    host = Host.query.filter_by(host_identifier=normalized_host).first()
    now = utc_now()
    if not host:
        host = Host(
            host_identifier=normalized_host,
            hostname=normalized_host.lower(),
            os_type="Unknown",
            department="Auto-Discovered",
        )
        db.session.add(host)

    host.isolation_status = "isolated"
    host.isolation_mode = mode
    host.last_action_id = action.id
    host.isolated_at = now
    host.restored_at = None
    db.session.flush()

    return True, {
        "action": "isolate_host",
        "host_identifier": normalized_host,
        "host_id": host.id,
        "mode": mode,
        "simulated": mode == "simulation",
        "message": (
            f"[SIMULATION] Host {normalized_host} marked as isolated in AIRS simulation state."
            if mode == "simulation"
            else f"[REAL-AUTHORIZED] Host {normalized_host} isolation policy applied."
        ),
    }


def rollback_host_isolation(
    *, host_identifier: str, reason: str, actor: User | None = None
) -> tuple[bool, dict]:
    valid, normalized_host = validate_host_identifier(host_identifier)
    if not valid or not normalized_host:
        return False, {"error": f"Invalid host identifier for rollback: {host_identifier}"}

    host = Host.query.filter_by(host_identifier=normalized_host).first()
    if not host:
        return False, {"error": f"Host {normalized_host} not found."}

    host.isolation_status = "normal"
    host.restored_at = utc_now()
    db.session.flush()
    return True, {
        "action": "rollback_host_isolation",
        "host_identifier": normalized_host,
        "reason": reason,
        "message": f"Host {normalized_host} restored from isolation to normal state.",
    }
