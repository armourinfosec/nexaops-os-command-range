"""Sessions, roles and CSRF protection."""
from __future__ import annotations

import functools
import hmac
import secrets

from flask import abort, current_app, flash, g, redirect, request, session, url_for

from .db import query

ROLE_RANK = {"Viewer": 1, "Operator": 2, "Administrator": 3}
ROLES = list(ROLE_RANK)


def load_user():
    g.user = None
    uid = session.get("uid")
    if uid is None:
        return
    row = query("SELECT * FROM users WHERE id = ?", (uid,), one=True)
    if row is None or row["status"] != "active":
        session.clear()
        return
    g.user = row


def has_role(role: str) -> bool:
    user = g.get("user")
    return bool(user) and ROLE_RANK.get(user["role"], 0) >= ROLE_RANK[role]


def login_required(view):
    @functools.wraps(view)
    def wrapped(*args, **kwargs):
        if g.get("user") is None:
            return redirect(url_for("auth.login", next=request.full_path.rstrip("?")))
        return view(*args, **kwargs)

    return wrapped


def role_required(role: str):
    def decorator(view):
        @functools.wraps(view)
        def wrapped(*args, **kwargs):
            if g.get("user") is None:
                return redirect(url_for("auth.login", next=request.full_path.rstrip("?")))
            if not has_role(role):
                abort(403)
            return view(*args, **kwargs)

        return wrapped

    return decorator


def csrf_token() -> str:
    token = session.get("csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["csrf_token"] = token
    return token


def check_csrf():
    if request.method not in ("POST", "PUT", "PATCH", "DELETE"):
        return None
    if request.path.startswith("/internal/"):
        return None
    sent = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token") or ""
    expected = session.get("csrf_token") or ""
    if not expected or not hmac.compare_digest(sent, expected):
        if current_app.config.get("TESTING_DISABLE_CSRF"):
            return None
        flash("Your session expired or the form was already submitted. Please try again.", "error")
        return redirect(request.referrer or url_for("dashboard.index")), 303
    return None


def safe_next(target: str | None) -> str:
    if target and target.startswith("/") and not target.startswith("//") and "\\" not in target:
        return target
    return url_for("dashboard.index")
