from functools import wraps

from flask import jsonify
from flask_jwt_extended import current_user, verify_jwt_in_request


def require_auth(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        verify_jwt_in_request()
        if current_user is None or not current_user.is_active:
            return jsonify({"error": "Account is inactive or does not exist."}), 401
        return fn(*args, **kwargs)

    return wrapper


def require_roles(*allowed_roles: str):
    def decorator(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            verify_jwt_in_request()
            if current_user is None or not current_user.is_active:
                return jsonify({"error": "Account is inactive or does not exist."}), 401
            if current_user.role not in allowed_roles:
                return (
                    jsonify(
                        {
                            "error": "Forbidden: insufficient role permissions.",
                            "required_roles": list(allowed_roles),
                            "current_role": current_user.role,
                        }
                    ),
                    403,
                )
            return fn(*args, **kwargs)

        return wrapper

    return decorator


def require_admin(fn):
    return require_roles("admin")(fn)
