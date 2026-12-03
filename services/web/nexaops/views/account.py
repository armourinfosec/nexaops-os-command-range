from __future__ import annotations

from flask import Blueprint, flash, g, redirect, render_template, request, url_for
from werkzeug.security import check_password_hash, generate_password_hash

from .. import audit
from ..apikeys import api_key_for
from ..auth import login_required
from ..db import execute, query
from .auth import EMAIL_RE

bp = Blueprint("account", __name__, url_prefix="/account")


@bp.get("")
@login_required
def index():
    activity = query("SELECT * FROM audit_log WHERE actor = ? ORDER BY id DESC LIMIT 12", (g.user["username"],))
    return render_template("account.html", activity=activity, api_key=api_key_for(g.user["username"]))


@bp.post("/profile")
@login_required
def profile():
    full_name = request.form.get("full_name", "").strip()
    email = request.form.get("email", "").strip()
    if len(full_name) < 3 or not EMAIL_RE.match(email):
        flash("Enter your full name and a valid email address.", "error")
    else:
        execute("UPDATE users SET full_name = ?, email = ? WHERE id = ?", (full_name, email, g.user["id"]))
        audit.record("account.profile_update", g.user["username"])
        flash("Profile updated.", "success")
    return redirect(url_for("account.index"))


@bp.post("/password")
@login_required
def password():
    current = request.form.get("current_password", "")
    new = request.form.get("new_password", "")
    confirm = request.form.get("confirm_password", "")
    if not check_password_hash(g.user["password_hash"], current):
        flash("Your current password is incorrect.", "error")
    elif len(new) < 10:
        flash("The new password must have at least 10 characters.", "error")
    elif new != confirm:
        flash("The new passwords do not match.", "error")
    else:
        execute("UPDATE users SET password_hash = ? WHERE id = ?", (generate_password_hash(new), g.user["id"]))
        audit.record("account.password_change", g.user["username"])
        flash("Password changed.", "success")
    return redirect(url_for("account.index"))
