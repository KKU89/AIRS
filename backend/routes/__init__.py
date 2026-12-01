from flask import Flask


def register_routes(app: Flask) -> None:
    from routes.alert_routes import alerts_bp
    from routes.audit_routes import audit_bp
    from routes.auth_routes import auth_bp
    from routes.dashboard_routes import dashboard_bp
    from routes.incident_routes import incidents_bp
    from routes.integration_routes import integrations_bp
    from routes.notification_routes import notifications_bp
    from routes.policy_routes import policies_bp
    from routes.response_routes import responses_bp
    from routes.settings_routes import settings_bp
    from routes.threat_routes import threat_bp
    from routes.user_routes import users_bp

    app.register_blueprint(auth_bp)
    app.register_blueprint(users_bp)
    app.register_blueprint(alerts_bp)
    app.register_blueprint(incidents_bp)
    app.register_blueprint(responses_bp)
    app.register_blueprint(policies_bp)
    app.register_blueprint(dashboard_bp)
    app.register_blueprint(audit_bp)
    app.register_blueprint(settings_bp)
    app.register_blueprint(threat_bp)
    app.register_blueprint(notifications_bp)
    app.register_blueprint(integrations_bp)
