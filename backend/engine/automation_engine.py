from flask import current_app

from actions.action_verifier import verify_action
from actions.host_isolator import execute_host_isolation, rollback_host_isolation
from actions.ip_blocker import execute_ip_block, rollback_ip_block
from database import db
from models import Incident, ResponseAction, ResponsePolicy, User
from services.audit_service import log_audit_event
from services.notification_service import dispatch_notification, get_notification_preferences
from utils.id_generator import generate_uid
from utils.time_utils import utc_now
from utils.validators import validate_host_identifier, validate_ip_address


def create_response_request(
    *,
    action_type: str,
    target: str,
    reason: str,
    incident_id: int | None = None,
    alert_id: int | None = None,
    policy: ResponsePolicy | None = None,
    actor: User | None = None,
    notify: bool = True,
) -> tuple[ResponseAction | None, str | None]:
    if action_type == "block_ip":
        ok, norm_target, _ = validate_ip_address(target)
        if not ok or not norm_target:
            return None, "Invalid target IP address for block_ip action."
    elif action_type == "isolate_host":
        ok, norm_target = validate_host_identifier(target)
        if not ok or not norm_target:
            return None, "Invalid target host_identifier for isolate_host action."
    else:
        return None, "Unsupported action_type. Must be 'block_ip' or 'isolate_host'."

    mode = current_app.config.get("RESPONSE_MODE", "simulation")
    if mode not in ("simulation", "real"):
        mode = "simulation"

    action = ResponseAction(
        action_uid=generate_uid("RSP"),
        incident_id=incident_id,
        alert_id=alert_id,
        policy_id=policy.id if policy else None,
        action_type=action_type,
        target=norm_target,
        execution_mode=mode,
        status="Pending",
        reason=reason,
        requested_by_id=actor.id if actor else None,
    )
    db.session.add(action)
    db.session.flush()

    if incident_id:
        inc = db.session.get(Incident, incident_id)
        if inc and inc.status in ("Open", "Investigating"):
            inc.status = "Pending Approval"

    log_audit_event(
        "response_requested",
        f"Response action {action.action_uid} ({action_type} -> {norm_target}, mode={mode}) created and awaiting admin approval.",
        actor=actor,
        target_type="response_action",
        target_id=action.action_uid,
        details={"action_type": action_type, "target": norm_target, "mode": mode},
    )

    prefs = get_notification_preferences()
    if notify and prefs.get("notify_pending_approval", True):
        dispatch_notification(
            event_type="pending_approval",
            title=f"Approval Required: {action_type} ({norm_target})",
            message=(
                f"Response action {action.action_uid} targeting {norm_target} "
                f"({mode} mode) requires administrator approval. Reason: {reason}"
            ),
            severity="High",
            related_alert_id=alert_id,
            related_incident_id=incident_id,
            related_action_id=action.id,
            actor=actor,
        )

    return action, None


def approve_response_action(action: ResponseAction, *, admin_user: User) -> tuple[bool, str]:
    if action.status != "Pending":
        return False, f"Only 'Pending' actions can be approved (current status: {action.status})."

    action.status = "Approved"
    action.approved_by_id = admin_user.id
    action.approved_at = utc_now()
    db.session.flush()

    log_audit_event(
        "response_approved",
        f"Admin '{admin_user.username}' approved response action {action.action_uid} ({action.action_type} -> {action.target}).",
        actor=admin_user,
        target_type="response_action",
        target_id=action.action_uid,
    )
    return True, "Response action approved."


def reject_response_action(
    action: ResponseAction, *, admin_user: User, reason: str = ""
) -> tuple[bool, str]:
    if action.status != "Pending":
        return False, f"Only 'Pending' actions can be rejected (current status: {action.status})."

    action.status = "Rejected"
    action.approved_by_id = admin_user.id
    action.approved_at = utc_now()
    if reason:
        action.verification_result = f"Rejected: {reason}"
    db.session.flush()

    if action.incident_id:
        inc = db.session.get(Incident, action.incident_id)
        if inc and inc.status == "Pending Approval":
            inc.status = "Investigating"

    log_audit_event(
        "response_rejected",
        f"Admin '{admin_user.username}' rejected response action {action.action_uid}.",
        actor=admin_user,
        target_type="response_action",
        target_id=action.action_uid,
        details={"reason": reason},
    )
    return True, "Response action rejected."


def execute_response_action(action: ResponseAction, *, actor: User) -> tuple[bool, str]:
    if action.status != "Approved":
        return False, f"Action must be 'Approved' before execution (current status: {action.status})."

    mode = current_app.config.get("RESPONSE_MODE", "simulation")
    if mode not in ("simulation", "real"):
        mode = "simulation"
    allow_real = current_app.config.get("ALLOW_REAL_RESPONSE", False)

    action.status = "Executing"
    action.execution_mode = mode
    db.session.flush()

    if action.incident_id:
        inc = db.session.get(Incident, action.incident_id)
        if inc and inc.status in ("Open", "Investigating", "Pending Approval"):
            inc.status = "Responding"

    if action.action_type == "block_ip":
        exec_ok, exec_details = execute_ip_block(
            target_ip=action.target,
            reason=action.reason,
            mode=mode,
            action=action,
            actor=actor,
            allow_real_response=allow_real,
        )
    elif action.action_type == "isolate_host":
        exec_ok, exec_details = execute_host_isolation(
            host_identifier=action.target,
            reason=action.reason,
            mode=mode,
            action=action,
            actor=actor,
            allow_real_response=allow_real,
        )
    else:
        exec_ok, exec_details = False, {"error": f"Unsupported action_type: {action.action_type}"}

    prefs = get_notification_preferences()

    if not exec_ok:
        action.status = "Failed"
        action.executed_at = utc_now()
        action.execution_details = exec_details
        action.verification_result = exec_details.get("error", "Execution failed.")
        db.session.flush()

        log_audit_event(
            "response_executed",
            f"Response action {action.action_uid} FAILED: {action.verification_result}",
            actor=actor,
            target_type="response_action",
            target_id=action.action_uid,
            details=exec_details,
            status="failed",
        )
        if prefs.get("notify_response_result", True):
            dispatch_notification(
                event_type="response_failure",
                title=f"Response Failed: {action.action_type} ({action.target})",
                message=f"Action {action.action_uid} failed: {action.verification_result}",
                severity="High",
                related_alert_id=action.alert_id,
                related_incident_id=action.incident_id,
                related_action_id=action.id,
                actor=actor,
            )
        return False, action.verification_result

    verified, verify_msg = verify_action(action)
    action.executed_at = utc_now()
    action.execution_details = exec_details
    action.verification_result = verify_msg
    action.status = "Successful" if verified else "Failed"
    db.session.flush()

    log_audit_event(
        "response_executed",
        f"Response action {action.action_uid} finished with status '{action.status}' ({mode} mode): {verify_msg}",
        actor=actor,
        target_type="response_action",
        target_id=action.action_uid,
        details=exec_details,
        status="success" if verified else "failed",
    )

    if prefs.get("notify_response_result", True):
        dispatch_notification(
            event_type="response_success" if verified else "response_failure",
            title=(
                f"Response Executed ({mode}): {action.action_type} ({action.target})"
                if verified
                else f"Response Verification Failed: {action.action_type} ({action.target})"
            ),
            message=f"Action {action.action_uid}: {verify_msg}",
            severity="Info" if verified else "High",
            related_alert_id=action.alert_id,
            related_incident_id=action.incident_id,
            related_action_id=action.id,
            actor=actor,
        )

    return verified, verify_msg


def rollback_response_action(
    action: ResponseAction, *, admin_user: User, reason: str = "Manual administrator rollback"
) -> tuple[bool, str]:
    if action.status != "Successful":
        return False, f"Only 'Successful' actions can be rolled back (current status: {action.status})."

    if action.action_type == "block_ip":
        rb_ok, rb_details = rollback_ip_block(
            target_ip=action.target, reason=reason, actor=admin_user
        )
    elif action.action_type == "isolate_host":
        rb_ok, rb_details = rollback_host_isolation(
            host_identifier=action.target, reason=reason, actor=admin_user
        )
    else:
        return False, f"Rollback unsupported for action_type: {action.action_type}"

    if not rb_ok:
        return False, rb_details.get("error", "Rollback failed.")

    action.status = "Rolled Back"
    action.rolled_back_at = utc_now()
    action.rollback_reason = reason
    action.execution_details = {**(action.execution_details or {}), "rollback": rb_details}
    db.session.flush()

    log_audit_event(
        "response_rollback",
        f"Admin '{admin_user.username}' rolled back response action {action.action_uid}: {reason}",
        actor=admin_user,
        target_type="response_action",
        target_id=action.action_uid,
        details=rb_details,
    )
    return True, rb_details.get("message", "Action rolled back successfully.")
