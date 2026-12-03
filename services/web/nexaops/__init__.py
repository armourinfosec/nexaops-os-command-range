"""NexaOps Infrastructure Manager — web application."""
from __future__ import annotations

from flask import Flask, g, jsonify, render_template, request

from . import api, auth, db, presentation
from .agents import AgentClient
from .config import APP_BUILD, APP_VERSION, load_config


def create_app(test_config: dict | None = None) -> Flask:
    app = Flask(__name__)
    app.config.update(load_config())
    if test_config:
        app.config.update(test_config)

    db.init_app(app)
    app.extensions["agents"] = AgentClient(app.config["AGENT_URLS"], app.config["AGENT_API_KEY"],
                                           timeout=app.config["AGENT_TIMEOUT"])
    presentation.register(app)
    app.jinja_env.globals.update(csrf_token=auth.csrf_token, has_role=auth.has_role)

    from .views import (account, admin, auth as auth_views, backups, dashboard, developers, files, internal,
                        inventory, logs, monitoring, reports)

    for module in (auth_views, dashboard, monitoring, inventory, files, logs, backups, reports,
                   admin, account, developers, internal):
        app.register_blueprint(module.bp)
    api.register(app)

    @app.before_request
    def _before():
        if request.path.startswith(("/static/", "/healthz", "/internal/")):
            g.user = None
            return None
        if api.is_api_path(request.path):
            g.user = None          # API calls authenticate with an API key, never with the session cookie
            return None
        auth.load_user()
        return auth.check_csrf()

    @app.context_processor
    def _template_context():
        user = g.get("user")
        alerts_open = 0
        org = "NexaOps"
        if user is not None:
            row = db.query("SELECT COUNT(*) AS n FROM alerts WHERE status = 'open'", one=True)
            alerts_open = row["n"] if row else 0
            org = db.setting("org_name", "NexaOps")
        return {
            "current_user": user,
            "csrf_token": auth.csrf_token,
            "has_role": auth.has_role,
            "open_alert_count": alerts_open,
            "org_name": org,
            "app_version": APP_VERSION,
            "app_build": APP_BUILD,
        }

    @app.after_request
    def _headers(resp):
        resp.headers.setdefault("X-Content-Type-Options", "nosniff")
        resp.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
        resp.headers.setdefault("Referrer-Policy", "same-origin")
        return resp

    @app.get("/healthz")
    def healthz():
        return {"ok": True, "service": "nexaops-web", "version": APP_VERSION}

    @app.errorhandler(403)
    def _forbidden(_e):
        return render_template("error.html", code=403, title="Access denied",
                               message="Your role does not include access to this area. "
                                       "Ask an administrator if you need it."), 403

    def _api_error(status: int, code: str, message: str):
        response = jsonify({"error": {"code": code, "message": message}})
        response.status_code = status
        return response

    @app.errorhandler(405)
    def _not_allowed(_e):
        if api.is_api_path(request.path):
            return _api_error(405, "method_not_allowed", f"{request.method} is not allowed on {request.path}.")
        return _e                  # pages keep Flask's own 405 answer

    @app.errorhandler(404)
    def _not_found(_e):
        if api.is_api_path(request.path):
            return _api_error(404, "not_found", f"No API resource at {request.path}.")
        return render_template("error.html", code=404, title="Page not found",
                               message="The page you requested does not exist or was moved."), 404

    @app.errorhandler(413)
    def _too_large(_e):
        return render_template("error.html", code=413, title="File too large",
                               message="Uploads are limited to 2 MB."), 413

    return app
