from flask import Blueprint, jsonify, request
from flask_jwt_extended import current_user

from database import db
from models import User
from services.audit_service import log_audit_event
from utils.auth_decorators import require_admin
from utils.pagination import paginate_query
from utils.validators import VALID_ROLES, validate_email

users_bp = Blueprint("users", __name__, url_prefix="/api/users")


@users_bp.get("")
@require_admin
def list_users():
    page = request.args.get("page", 1, type=int)
    per_page = request.args.get("per_page", 20, type=int)
    role_filter = request.args.get("role", "").strip().lower()
    search = request.args.get("search", "").strip()

    query = User.query
    if role_filter in VALID_ROLES:
        query = query.filter_by(role=role_filter)
    if search:
        pattern = f"%{search}%"
        query = query.filter(
            (User.username.ilike(pattern))
            | (User.email.ilike(pattern))
            | (User.full_name.ilike(pattern))
        )

    query = query.order_by(User.created_at.desc())
    result = paginate_query(query, page=page, per_page=per_page)
    return jsonify({"users": result["items"], "pagination": result["pagination"]})


@users_bp.post("")
@require_admin
def create_user():
    data = request.get_json(silent=True) or {}
    username = (data.get("username") or "").strip()
    email = (data.get("email") or "").strip().lower()
    full_name = (data.get("full_name") or "").strip()
    role = (data.get("role") or "analyst").strip().lower()
    password = data.get("password") or ""

    if len(username) < 3:
        return jsonify({"error": "Username must be at least 3 characters."}), 400
    if not validate_email(email):
        return jsonify({"error": "Valid email address is required."}), 400
    if role not in VALID_ROLES:
        return jsonify({"error": f"Invalid role. Must be one of: {sorted(VALID_ROLES)}"}), 400
    if len(password) < 8:
        return jsonify({"error": "Password must be at least 8 characters."}), 400

    if User.query.filter((User.username == username) | (User.email == email)).first():
        return jsonify({"error": "Username or email already exists."}), 409

    user = User(
        username=username,
        email=email,
        full_name=full_name or username,
        role=role,
        is_active=True,
    )
    user.set_password(password)
    db.session.add(user)
    db.session.flush()

    log_audit_event(
        "configuration_changed",
        f"Admin '{current_user.username}' created user '{user.username}' with role '{user.role}'.",
        actor=current_user,
        target_type="user",
        target_id=user.id,
        details={"username": user.username, "role": user.role},
        commit=True,
    )
    return jsonify({"message": "User created.", "user": user.to_dict()}), 201


@users_bp.patch("/<int:user_id>")
@require_admin
def update_user(user_id: int):
    user = db.session.get(User, user_id)
    if not user:
        return jsonify({"error": "User not found."}), 404

    data = request.get_json(silent=True) or {}
    if "full_name" in data:
        user.full_name = str(data["full_name"]).strip()
    if "role" in data:
        new_role = str(data["role"]).strip().lower()
        if new_role not in VALID_ROLES:
            return jsonify({"error": "Invalid role."}), 400
        if user.id == current_user.id and new_role != "admin":
            return jsonify({"error": "Cannot demote your own administrator account."}), 400
        user.role = new_role
    if "is_active" in data:
        active = bool(data["is_active"])
        if user.id == current_user.id and not active:
            return jsonify({"error": "Cannot deactivate your own administrator account."}), 400
        user.is_active = active

    log_audit_event(
        "configuration_changed",
        f"Admin '{current_user.username}' updated user '{user.username}'.",
        actor=current_user,
        target_type="user",
        target_id=user.id,
        details={"role": user.role, "is_active": user.is_active},
        commit=True,
    )
    return jsonify({"message": "User updated.", "user": user.to_dict()})
