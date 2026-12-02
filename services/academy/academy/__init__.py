"""OpsRange Academy — training dashboard for the NexaOps OS command injection range."""
from __future__ import annotations

import hmac
import secrets
from pathlib import Path

from flask import Flask, abort, request, session

from .catalog import Catalog
from .clients import AgentClient, WebClient
from .config import Settings, load_settings
from .solve import SolveFeed, start_watcher
from .solve import bp as solve_bp
from .store import ProgressStore

__all__ = ["create_app"]


def create_app(settings: Settings | None = None, agent_factory=None, web_factory=None) -> Flask:
    settings = settings or load_settings()
    app = Flask(__name__)
    app.config.update(
        SECRET_KEY=settings.secret_key,
        SESSION_COOKIE_NAME="opsrange_session",
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        MAX_CONTENT_LENGTH=64 * 1024,
        TEMPLATES_AUTO_RELOAD=False,
    )
    app.extensions["settings"] = settings
    app.extensions["catalog"] = Catalog(settings.labs_dir)
    app.extensions["store"] = ProgressStore(settings.database_path)
    app.extensions["solve_feed"] = SolveFeed(settings.database_path)

    def default_agent_factory(agent_service: str) -> AgentClient:
        return AgentClient(settings.agent_url(agent_service), settings.control_token,
                           timeout=settings.agent_timeout, reset_timeout=settings.reset_timeout)

    def default_web_factory() -> WebClient:
        return WebClient(settings.web_internal_url, settings.control_token)

    app.extensions["agent_factory"] = agent_factory or default_agent_factory
    app.extensions["web_factory"] = web_factory or default_web_factory
    docs_dir = Path("/srv/docs")
    if not docs_dir.is_dir():
        docs_dir = Path(__file__).resolve().parent.parent.parent.parent / "docs"
    app.extensions["docs_dir"] = docs_dir

    @app.before_request
    def _csrf_protect():
        # /__solve/ takes JSON-only POSTs (a plain cross-site form gets 415); it changes nothing but messages.
        if request.method == "POST" and not request.path.startswith("/__solve/"):
            expected = session.get("csrf_token", "")
            supplied = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token", "")
            if not expected or not hmac.compare_digest(expected, supplied):
                abort(400, description="Your session expired. Reload the page and try again.")

    @app.context_processor
    def _inject_globals():
        if "csrf_token" not in session:
            session["csrf_token"] = secrets.token_urlsafe(32)
        return {"csrf_token": session["csrf_token"], "settings": settings}

    @app.after_request
    def _security_headers(response):
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; "
            "frame-ancestors 'none'; base-uri 'self'; form-action 'self'")
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("Referrer-Policy", "same-origin")
        response.headers.setdefault("X-Frame-Options", "DENY")
        return response

    from .views import bp

    app.register_blueprint(bp)
    app.register_blueprint(solve_bp)
    # The check a lab page triggers also runs on a 3 s server-side timer, so a solve is announced with no
    # academy page open. Tests inject fake agents and call solve.check_once directly instead.
    if settings.solve_watcher and agent_factory is None:
        start_watcher(app)
    return app
