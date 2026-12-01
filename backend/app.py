import os
import sys
from pathlib import Path

# Ensure backend directory is on sys.path whether run from root or backend/
BACKEND_DIR = Path(__file__).resolve().parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from flask import Flask, jsonify
from flask_cors import CORS

from config import CONFIG_MAP
from database import bcrypt, db, jwt, migrate
import models  # noqa: F401  Ensure all models are registered for SQLAlchemy & Flask-Migrate
from models import RevokedToken, User


def create_app(config_name: str | None = None) -> Flask:
    env_name = config_name or os.getenv("FLASK_ENV", "development")
    config_cls = CONFIG_MAP.get(env_name, CONFIG_MAP["development"])

    app = Flask(__name__)
    app.config.from_object(config_cls)

    if env_name == "production":
        for required_var in ("SECRET_KEY", "JWT_SECRET_KEY", "SQLALCHEMY_DATABASE_URI"):
            if not app.config.get(required_var):
                raise RuntimeError(f"Missing required production configuration: {required_var}")

    db.init_app(app)
    migrate.init_app(app, db, directory=str(BACKEND_DIR / "migrations"))
    bcrypt.init_app(app)
    jwt.init_app(app)

    CORS(
        app,
        resources={r"/api/*": {"origins": app.config.get("CORS_ORIGINS", "*")}},
        supports_credentials=False,
        allow_headers=["Content-Type", "Authorization"],
        methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    )

    _register_jwt_callbacks()
    _register_error_handlers(app)
    _register_health_route(app)
    _register_blueprints(app)
    _register_cli_commands(app)

    return app


def _register_jwt_callbacks() -> None:
    @jwt.token_in_blocklist_loader
    def check_if_token_revoked(_jwt_header, jwt_payload) -> bool:
        jti = jwt_payload.get("jti")
        if not jti:
            return True
        return db.session.query(RevokedToken.id).filter_by(jti=jti).first() is not None

    @jwt.user_lookup_loader
    def user_lookup_callback(_jwt_header, jwt_data):
        identity = jwt_data.get("sub")
        if identity is None:
            return None
        try:
            user_id = int(identity)
        except (TypeError, ValueError):
            return None
        return db.session.get(User, user_id)

    @jwt.revoked_token_loader
    def revoked_token_response(_jwt_header, _jwt_payload):
        return jsonify({"error": "Token has been revoked. Please log in again."}), 401

    @jwt.expired_token_loader
    def expired_token_response(_jwt_header, _jwt_payload):
        return jsonify({"error": "Authentication token has expired."}), 401

    @jwt.invalid_token_loader
    def invalid_token_response(reason):
        return jsonify({"error": f"Invalid authentication token: {reason}"}), 401

    @jwt.unauthorized_loader
    def missing_token_response(reason):
        return jsonify({"error": f"Authorization required: {reason}"}), 401


def _register_error_handlers(app: Flask) -> None:
    @app.errorhandler(404)
    def not_found(_err):
        return jsonify({"error": "Resource not found."}), 404

    @app.errorhandler(405)
    def method_not_allowed(_err):
        return jsonify({"error": "Method not allowed."}), 405

    @app.errorhandler(500)
    def internal_error(_err):
        db.session.rollback()
        return jsonify({"error": "Internal server error."}), 500


def _register_health_route(app: Flask) -> None:
    @app.get("/api/health")
    def health_check():
        db_ok = False
        db_error = None
        try:
            db.session.execute(db.text("SELECT 1"))
            db_ok = True
        except Exception as exc:
            db_error = str(exc)

        status_code = 200 if db_ok else 503
        return (
            jsonify(
                {
                    "status": "healthy" if db_ok else "degraded",
                    "service": "Automated Incident Response System (AIRS)",
                    "database": "connected" if db_ok else f"error: {db_error}",
                    "response_mode": app.config.get("RESPONSE_MODE", "simulation"),
                }
            ),
            status_code,
        )


def _register_blueprints(app: Flask) -> None:
    # Blueprints are registered incrementally as routes are built in Phase 2-4
    from routes import register_routes

    register_routes(app)


def _register_cli_commands(app: Flask) -> None:
    import click
    from database.seed import seed_defaults

    @app.cli.command("seed")
    def seed_command():
        """Seed default response policies, sample hosts, and rule settings."""
        result = seed_defaults()
        click.echo(f"Seeded defaults: {result}")

    @app.cli.command("create-admin")
    @click.option("--username", prompt=True)
    @click.option("--email", prompt=True)
    @click.option("--full-name", default="SOC Administrator")
    @click.option("--password", prompt=True, hide_input=True, confirmation_prompt=True)
    def create_admin_command(username: str, email: str, full_name: str, password: str):
        """Create an initial administrator user securely."""
        if User.query.filter((User.username == username) | (User.email == email)).first():
            click.echo("Error: User with this username or email already exists.", err=True)
            raise SystemExit(1)
        user = User(
            username=username.strip(),
            email=email.strip().lower(),
            full_name=full_name.strip(),
            role="admin",
            is_active=True,
        )
        user.set_password(password)
        db.session.add(user)
        db.session.commit()
        click.echo(f"Administrator '{user.username}' created successfully (ID={user.id}).")


if __name__ == "__main__":
    app = create_app()
    app.run(host="0.0.0.0", port=int(os.getenv("PORT", "5000")))
