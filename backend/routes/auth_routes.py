from flask import Blueprint, jsonify, request
from flask_jwt_extended import create_access_token, current_user, get_jwt

from database import db
from models import RevokedToken, User
from services.audit_service import log_audit_event
from utils.auth_decorators import require_auth
from utils.time_utils import utc_now

auth_bp = Blueprint("auth", __name__, url_prefix="/api/auth")


@auth_bp.post("/login")
def login():
    data = request.get_json(silent=True) or {}
    identifier = (data.get("username") or data.get("email") or "").strip()
    password = data.get("password") or ""

    if not identifier or not password:
        return jsonify({"error": "Username/email and password are required."}), 400

    user = User.query.filter(
        (User.username == identifier) | (User.email == identifier.lower())
    ).first()

    if user is None or not user.check_password(password):
        log_audit_event(
            "login_failed",
            f"Failed login attempt for identifier '{identifier}'.",
            actor=user,
            actor_username=identifier,
            target_type="auth",
            status="failed",
            commit=True,
        )
        return jsonify({"error": "Invalid credentials."}), 401

    if not user.is_active:
        log_audit_event(
            "login_failed",
            f"Blocked login attempt for inactive account '{user.username}'.",
            actor=user,
            target_type="user",
            target_id=user.id,
            status="failed",
            commit=True,
        )
        return jsonify({"error": "User account is deactivated."}), 403

    user.last_login_at = utc_now()
    access_token = create_access_token(
        identity=str(user.id),
        additional_claims={"role": user.role, "username": user.username},
    )

    log_audit_event(
        "login_success",
        f"User '{user.username}' logged in successfully.",
        actor=user,
        target_type="user",
        target_id=user.id,
        commit=True,
    )

    return jsonify(
        {
            "message": "Login successful.",
            "access_token": access_token,
            "user": user.to_dict(),
        }
    )


@auth_bp.post("/logout")
@require_auth
def logout():
    jwt_data = get_jwt()
    jti = jwt_data.get("jti")
    if jti and not RevokedToken.query.filter_by(jti=jti).first():
        db.session.add(RevokedToken(jti=jti, user_id=current_user.id))

    log_audit_event(
        "logout",
        f"User '{current_user.username}' logged out.",
        actor=current_user,
        target_type="user",
        target_id=current_user.id,
        commit=True,
    )
    return jsonify({"message": "Logged out successfully."})


@auth_bp.get("/me")
@require_auth
def get_me():
    return jsonify({"user": current_user.to_dict()})


@auth_bp.post("/change-password")
@require_auth
def change_password():
    data = request.get_json(silent=True) or {}
    current_pw = data.get("current_password") or ""
    new_pw = data.get("new_password") or ""

    if not current_pw or not new_pw:
        return jsonify({"error": "Both current_password and new_password are required."}), 400
    if not current_user.check_password(current_pw):
        return jsonify({"error": "Current password is incorrect."}), 400
    if len(new_pw) < 8:
        return jsonify({"error": "New password must be at least 8 characters long."}), 400

    current_user.set_password(new_pw)
    log_audit_event(
        "configuration_changed",
        f"User '{current_user.username}' changed their password.",
        actor=current_user,
        target_type="user",
        target_id=current_user.id,
        commit=True,
    )
    return jsonify({"message": "Password updated successfully."})
