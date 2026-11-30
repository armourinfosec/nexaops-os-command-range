from __future__ import annotations

import re

from flask import Blueprint, flash, g, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

from .. import audit
from ..auth import safe_next
from ..db import execute, query, setting, utcnow

bp = Blueprint("auth", __name__)

USERNAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{2,31}$")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def _start_session(user) -> None:
    session.clear()
    session["uid"] = user["id"]
    session.permanent = True
    execute("UPDATE users SET last_login_at = ? WHERE id = ?", (utcnow(), user["id"]))


@bp.route("/login", methods=["GET", "POST"])
def login():
    if g.get("user"):
        return redirect(url_for("dashboard.index"))
    error = None
    username = ""
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        user = query("SELECT * FROM users WHERE username = ?", (username,), one=True)
        if user is None or not user["password_hash"] or not check_password_hash(user["password_hash"], password):
            audit.record("auth.login_failed", username, "Invalid credentials", actor=username or "anonymous")
            error = "The username or password is incorrect."
        elif user["status"] != "active":
            audit.record("auth.login_failed", username, "Account disabled", actor=username)
            error = "This account is disabled. Contact your administrator."
        else:
            _start_session(user)
            audit.record("auth.login", user["username"], "Interactive sign-in", actor=user["username"])
            return redirect(safe_next(request.args.get("next")))
    return render_template("auth/login.html", error=error, username=username)


@bp.route("/register", methods=["GET", "POST"])
def register():
    if g.get("user"):
        return redirect(url_for("dashboard.index"))
    errors = {}
    form = {"full_name": "", "username": "", "email": ""}
    if request.method == "POST":
        form = {k: request.form.get(k, "").strip() for k in form}
        password = request.form.get("password", "")
        confirm = request.form.get("password_confirm", "")
        if len(form["full_name"]) < 3:
            errors["full_name"] = "Enter your full name."
        if not USERNAME_RE.match(form["username"]):
            errors["username"] = "3–32 characters: letters, digits, dot, dash or underscore."
        elif query("SELECT 1 FROM users WHERE username = ?", (form["username"],), one=True):
            errors["username"] = "This username is already taken."
        if not EMAIL_RE.match(form["email"]):
            errors["email"] = "Enter a valid email address."
        if len(password) < 10:
            errors["password"] = "Use at least 10 characters."
        elif password != confirm:
            errors["password_confirm"] = "The passwords do not match."
        if not errors:
            role = setting("default_signup_role", "Operator")
            if role not in ("Viewer", "Operator", "Administrator"):
                role = "Viewer"
            uid = execute(
                "INSERT INTO users (username, full_name, email, password_hash, role, job_title, department, status, created_at)"
                " VALUES (?,?,?,?,?,?,?,?,?)",
                (form["username"], form["full_name"], form["email"], generate_password_hash(password), role,
                 "", "", "active", utcnow()))
            audit.record("user.register", form["username"], f"Self-registration, role {role}", actor=form["username"])
            user = query("SELECT * FROM users WHERE id = ?", (uid,), one=True)
            _start_session(user)
            flash(f"Welcome to NexaOps, {form['full_name'].split()[0]}. Your account has the {role} role.", "success")
            return redirect(url_for("dashboard.index"))
    return render_template("auth/register.html", errors=errors, form=form)


@bp.route("/logout", methods=["GET", "POST"])
def logout():
    user = g.get("user")
    if user:
        audit.record("auth.logout", user["username"], actor=user["username"])
    session.clear()
    flash("You have been signed out.", "info")
    return redirect(url_for("auth.login"))
