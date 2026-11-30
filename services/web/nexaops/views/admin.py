from __future__ import annotations

import re
import secrets

from flask import Blueprint, abort, current_app, flash, g, redirect, render_template, request, url_for
from werkzeug.security import generate_password_hash

from .. import audit
from ..auth import ROLES, role_required
from ..config import AGENTS
from ..db import execute, query, utc_in, utcnow
from . import AgentError, call_agent, int_or
from .auth import EMAIL_RE, USERNAME_RE

bp = Blueprint("admin", __name__, url_prefix="/admin")

JOB_TYPES = {"port_audit": "Port audit", "log_digest": "Log digest", "backup": "Backup",
             "availability_poll": "Availability polling"}
MAINTENANCE_TASKS = [
    ("rotate_logs", "Rotate service logs", "Compresses and rotates the log files of a service and removes "
                                           "rotated files older than the retention period."),
    ("purge_temp", "Purge temporary files", "Removes temporary and spool files older than the retention period."),
    ("rebuild_index", "Rebuild search index", "Rebuilds the log search index for the selected service."),
    ("verify_config", "Verify service configuration", "Validates the configuration files of a service."),
]
SERVICES_HINT = ["nginx", "postgresql", "rabbitmq", "nexaops-api", "sshd"]
TARGET_RE = re.compile(r"[A-Za-z0-9.-]+")


# ---------------------------------------------------------------- scheduled jobs

def _parse_targets(text: str):
    targets, bad = [], []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        if TARGET_RE.match(line):
            targets.append(line)
        else:
            bad.append(line)
    return targets, bad


def _parse_ports(text: str):
    ports = []
    for part in text.replace(" ", "").split(","):
        if not part:
            continue
        n = int_or(part, None, 1, 65535)
        if n is None:
            return None
        ports.append(n)
    return ports or None


@bp.get("/jobs")
@role_required("Administrator")
def jobs():
    rows = query("SELECT j.*, (SELECT COUNT(*) FROM job_runs r WHERE r.job_id = j.id AND r.status IN ('queued','running'))"
                 " AS pending FROM scheduled_jobs j ORDER BY j.id")
    runs = query("SELECT r.*, j.name AS job_name, j.job_type FROM job_runs r JOIN scheduled_jobs j ON j.id = r.job_id"
                 " ORDER BY r.id DESC LIMIT 15")
    return render_template("admin/jobs.html", jobs=rows, runs=runs, job_types=JOB_TYPES)


def _job_form(job=None):
    if request.method == "POST":
        return {"name": request.form.get("name", "").strip(), "description": request.form.get("description", "").strip(),
                "targets": request.form.get("targets", ""), "ports": request.form.get("ports", ""),
                "interval_minutes": request.form.get("interval_minutes", "60"),
                "enabled": request.form.get("enabled") == "on"}
    if job is None:
        return {"name": "", "description": "", "targets": "", "ports": "22,443", "interval_minutes": "60",
                "enabled": True}
    return {"name": job["name"], "description": job["description"], "targets": job["targets"], "ports": job["ports"],
            "interval_minutes": str(job["interval_minutes"]), "enabled": bool(job["enabled"])}


def _validate_job(form, job_type):
    errors = {}
    if not form["name"]:
        errors["name"] = "Give the job a name."
    interval = int_or(form["interval_minutes"], None, 5, 10080)
    if interval is None:
        errors["interval_minutes"] = "Interval must be between 5 and 10080 minutes."
    targets, ports = [], []
    if job_type == "port_audit":
        targets, bad = _parse_targets(form["targets"])
        if bad:
            errors["targets"] = "Not a valid host name or address: " + ", ".join(bad[:3])
        elif not targets:
            errors["targets"] = "Enter at least one target, one per line."
        elif len(targets) > 50:
            errors["targets"] = "A port audit is limited to 50 targets."
        ports = _parse_ports(form["ports"])
        if ports is None:
            errors["ports"] = "Enter ports as a comma-separated list, e.g. 22,443."
        elif len(ports) > 10:
            errors["ports"] = "A port audit is limited to 10 ports."
    return errors, interval, targets, ports


@bp.route("/jobs/new", methods=["GET", "POST"])
@role_required("Administrator")
def new_job():
    form = _job_form()
    errors = {}
    if request.method == "POST":
        errors, interval, targets, ports = _validate_job(form, "port_audit")
        if not errors:
            jid = execute("INSERT INTO scheduled_jobs (name, job_type, description, targets, ports, interval_minutes,"
                          " enabled, next_run_at, created_by, created_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
                          (form["name"], "port_audit", form["description"], "\n".join(targets),
                           ",".join(str(p) for p in ports), interval, 1 if form["enabled"] else 0, utc_in(interval),
                           g.user["username"], utcnow()))
            audit.record("job.create", form["name"], f"port_audit, {len(targets)} targets")
            flash(f"Scheduled job “{form['name']}” created.", "success")
            return redirect(url_for("admin.job_detail", job_id=jid))
    return render_template("admin/job_form.html", form=form, errors=errors, job=None, job_type="port_audit",
                           job_types=JOB_TYPES)


@bp.route("/jobs/<int:job_id>/edit", methods=["GET", "POST"])
@role_required("Administrator")
def edit_job(job_id: int):
    job = query("SELECT * FROM scheduled_jobs WHERE id = ?", (job_id,), one=True)
    if job is None:
        abort(404)
    form = _job_form(job)
    errors = {}
    if request.method == "POST":
        errors, interval, targets, ports = _validate_job(form, job["job_type"])
        if not errors:
            if job["job_type"] == "port_audit":
                execute("UPDATE scheduled_jobs SET name = ?, description = ?, targets = ?, ports = ?, interval_minutes = ?,"
                        " enabled = ?, updated_at = ? WHERE id = ?",
                        (form["name"], form["description"], "\n".join(targets), ",".join(str(p) for p in ports),
                         interval, 1 if form["enabled"] else 0, utcnow(), job_id))
            else:
                execute("UPDATE scheduled_jobs SET name = ?, description = ?, interval_minutes = ?, enabled = ?,"
                        " updated_at = ? WHERE id = ?",
                        (form["name"], form["description"], interval, 1 if form["enabled"] else 0, utcnow(), job_id))
            audit.record("job.update", form["name"])
            flash("Job updated.", "success")
            return redirect(url_for("admin.job_detail", job_id=job_id))
    return render_template("admin/job_form.html", form=form, errors=errors, job=job, job_type=job["job_type"],
                           job_types=JOB_TYPES)


@bp.get("/jobs/<int:job_id>")
@role_required("Administrator")
def job_detail(job_id: int):
    job = query("SELECT * FROM scheduled_jobs WHERE id = ?", (job_id,), one=True)
    if job is None:
        abort(404)
    runs = query("SELECT * FROM job_runs WHERE job_id = ? ORDER BY id DESC LIMIT 25", (job_id,))
    backup_set = None
    if job["backup_set_id"]:
        backup_set = query("SELECT * FROM backup_sets WHERE id = ?", (job["backup_set_id"],), one=True)
    stats = query("SELECT COUNT(*) AS n, SUM(status = 'succeeded') AS ok, AVG(duration_ms) AS avg_ms FROM job_runs"
                  " WHERE job_id = ? AND status IN ('succeeded','failed')", (job_id,), one=True)
    return render_template("admin/job_detail.html", job=job, runs=runs, job_types=JOB_TYPES, backup_set=backup_set,
                           stats=stats)


@bp.post("/jobs/<int:job_id>/run")
@role_required("Administrator")
def run_job(job_id: int):
    job = query("SELECT * FROM scheduled_jobs WHERE id = ?", (job_id,), one=True)
    if job is None:
        abort(404)
    run_id = execute("INSERT INTO job_runs (job_id, queued_at, status, triggered_by) VALUES (?,?,?,?)",
                     (job_id, utcnow(), "queued", g.user["username"]))
    audit.record("job.run_now", job["name"], f"run #{run_id}")
    flash(f"“{job['name']}” was queued (run #{run_id}). The job runner picks it up within a few seconds.", "info")
    return redirect(request.referrer or url_for("admin.job_detail", job_id=job_id))


@bp.post("/jobs/<int:job_id>/toggle")
@role_required("Administrator")
def toggle_job(job_id: int):
    job = query("SELECT * FROM scheduled_jobs WHERE id = ?", (job_id,), one=True)
    if job is None:
        abort(404)
    enabled = 0 if job["enabled"] else 1
    execute("UPDATE scheduled_jobs SET enabled = ?, next_run_at = ?, updated_at = ? WHERE id = ?",
            (enabled, utc_in(job["interval_minutes"]) if enabled else job["next_run_at"], utcnow(), job_id))
    audit.record("job.enable" if enabled else "job.disable", job["name"])
    flash(f"“{job['name']}” {'enabled' if enabled else 'paused'}.", "success")
    return redirect(request.referrer or url_for("admin.jobs"))


# ---------------------------------------------------------------- maintenance

@bp.route("/maintenance", methods=["GET", "POST"])
@role_required("Administrator")
def maintenance():
    form = {"task": request.form.get("task", "rotate_logs"), "service": request.form.get("service", ""),
            "retention_days": request.form.get("retention_days", "14")}
    result = None
    error = None
    if request.method == "POST":
        retention = int_or(form["retention_days"], None, 1, 90)
        if form["task"] not in dict((t[0], t[1]) for t in MAINTENANCE_TASKS):
            error = "Select a maintenance task."
        elif form["task"] in ("rotate_logs", "rebuild_index", "verify_config") and not form["service"].strip():
            error = "Enter the service name."
        elif retention is None:
            error = "Retention must be between 1 and 90 days."
        else:
            try:
                result = call_agent("maint", "maintenance.run",
                                    {"task": form["task"], "service": form["service"], "retention_days": retention})
            except AgentError as exc:
                error = exc.message
            else:
                execute("INSERT INTO maintenance_runs (task, service, retention_days, status, message, duration_ms,"
                        " username, created_at) VALUES (?,?,?,?,?,?,?,?)",
                        (form["task"], form["service"][:120], retention, result.get("status") or "completed",
                         (result.get("message") or "")[:1000], result.get("duration_ms"), g.user["username"], utcnow()))
                audit.record("maintenance.run", form["task"],
                             f"service={form['service'][:80]} retention={retention}")
    history = query("SELECT * FROM maintenance_runs ORDER BY id DESC LIMIT 12")
    return render_template("admin/maintenance.html", form=form, result=result, error=error, history=history,
                           tasks=MAINTENANCE_TASKS, services=SERVICES_HINT)


# ---------------------------------------------------------------- settings

SETTING_FIELDS = [
    ("org_name", "Organization name", "text"),
    ("support_email", "Support contact", "email"),
    ("timezone", "Default time zone", "text"),
    ("default_signup_role", "Role for self-registered accounts", "role"),
    ("session_timeout_minutes", "Session timeout (minutes)", "number"),
    ("audit_retention_days", "Audit log retention (days)", "number"),
    ("poll_interval_minutes", "Availability polling interval (minutes)", "number"),
    ("smtp_relay", "SMTP relay", "text"),
    ("maintenance_window", "Standard maintenance window", "text"),
]


@bp.route("/settings", methods=["GET", "POST"])
@role_required("Administrator")
def settings():
    values = {r["key"]: r["value"] for r in query("SELECT key, value FROM settings")}
    if request.method == "POST":
        changed = []
        for key, _label, kind in SETTING_FIELDS:
            new = request.form.get(key, "").strip()
            if kind == "number" and int_or(new, None, 1, 100000) is None:
                flash(f"“{_label}” must be a positive number.", "error")
                return redirect(url_for("admin.settings"))
            if kind == "role" and new not in ROLES:
                flash("Select a valid role.", "error")
                return redirect(url_for("admin.settings"))
            if new and new != values.get(key):
                execute("INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                        (key, new))
                changed.append(f"{key}: {values.get(key, '')} → {new}")
        for c in changed:
            audit.record("settings.update", c.split(":")[0], c.split(": ", 1)[1])
        flash("Settings saved." if changed else "No changes to save.", "success" if changed else "info")
        return redirect(url_for("admin.settings"))
    urls = current_app.config["AGENT_URLS"]
    services = [{"key": k, "label": v, "configured": bool(urls.get(k)),
                 "endpoint": (urls.get(k) or "").replace("http://", "")} for k, v in AGENTS.items()]
    return render_template("admin/settings.html", values=values, fields=SETTING_FIELDS, roles=ROLES, services=services)


# ---------------------------------------------------------------- audit log

@bp.get("/audit")
@role_required("Administrator")
def audit_log():
    f = {k: request.args.get(k, "").strip() for k in ("actor", "action", "q")}
    page = int_or(request.args.get("page", "1"), 1, 1, 10000)
    sql = "SELECT * FROM audit_log WHERE 1=1"
    args = []
    if f["actor"]:
        sql += " AND actor = ?"
        args.append(f["actor"])
    if f["action"]:
        sql += " AND action LIKE ?"
        args.append(f["action"] + "%")
    if f["q"]:
        sql += " AND (target LIKE ? OR details LIKE ? OR ip LIKE ?)"
        args += [f"%{f['q']}%"] * 3
    total = query(sql.replace("SELECT *", "SELECT COUNT(*) AS n", 1), args, one=True)["n"]
    rows = query(sql + " ORDER BY id DESC LIMIT 50 OFFSET ?", args + [(page - 1) * 50])
    actors = [r["actor"] for r in query("SELECT DISTINCT actor FROM audit_log ORDER BY actor")]
    actions = sorted({r["action"].split(".")[0] for r in query("SELECT DISTINCT action FROM audit_log")})
    return render_template("admin/audit.html", rows=rows, f=f, page=page, total=total, pages=max(1, (total + 49) // 50),
                           actors=actors, actions=actions)


# ---------------------------------------------------------------- users

@bp.get("/users")
@role_required("Administrator")
def users():
    rows = query("SELECT * FROM users ORDER BY status, CASE role WHEN 'Administrator' THEN 0 WHEN 'Operator' THEN 1"
                 " ELSE 2 END, full_name")
    counts = {r["role"]: r["n"] for r in query("SELECT role, COUNT(*) AS n FROM users WHERE status = 'active' GROUP BY role")}
    return render_template("admin/users.html", users=rows, roles=ROLES, counts=counts,
                           temp_password=None, temp_user=None)


@bp.post("/users")
@role_required("Administrator")
def create_user():
    username = request.form.get("username", "").strip()
    full_name = request.form.get("full_name", "").strip()
    email = request.form.get("email", "").strip()
    role = request.form.get("role", "Viewer")
    job_title = request.form.get("job_title", "").strip()
    if not USERNAME_RE.match(username) or len(full_name) < 3 or not EMAIL_RE.match(email) or role not in ROLES:
        flash("Enter a valid username, full name, email address and role.", "error")
        return redirect(url_for("admin.users"))
    if query("SELECT 1 FROM users WHERE username = ?", (username,), one=True):
        flash("This username is already taken.", "error")
        return redirect(url_for("admin.users"))
    temp = secrets.token_urlsafe(9)
    execute("INSERT INTO users (username, full_name, email, password_hash, role, job_title, status, created_at)"
            " VALUES (?,?,?,?,?,?,?,?)",
            (username, full_name, email, generate_password_hash(temp), role, job_title, "active", utcnow()))
    audit.record("user.create", username, f"role {role}")
    rows = query("SELECT * FROM users ORDER BY status, full_name")
    counts = {r["role"]: r["n"] for r in query("SELECT role, COUNT(*) AS n FROM users WHERE status = 'active' GROUP BY role")}
    flash(f"Account {username} created.", "success")
    return render_template("admin/users.html", users=rows, roles=ROLES, counts=counts, temp_password=temp,
                           temp_user=username)


@bp.post("/users/<int:user_id>/role")
@role_required("Administrator")
def change_role(user_id: int):
    user = query("SELECT * FROM users WHERE id = ?", (user_id,), one=True)
    role = request.form.get("role", "")
    if user is None or role not in ROLES:
        abort(400)
    if user["id"] == g.user["id"] and role != "Administrator":
        flash("You cannot remove your own administrator role.", "error")
        return redirect(url_for("admin.users"))
    if role != user["role"]:
        execute("UPDATE users SET role = ? WHERE id = ?", (role, user_id))
        audit.record("user.role_change", user["username"], f"{user['role']} → {role}")
        flash(f"{user['full_name']} is now {role}.", "success")
    return redirect(url_for("admin.users"))


@bp.post("/users/<int:user_id>/status")
@role_required("Administrator")
def toggle_status(user_id: int):
    user = query("SELECT * FROM users WHERE id = ?", (user_id,), one=True)
    if user is None:
        abort(404)
    if user["id"] == g.user["id"]:
        flash("You cannot disable your own account.", "error")
        return redirect(url_for("admin.users"))
    new = "disabled" if user["status"] == "active" else "active"
    execute("UPDATE users SET status = ? WHERE id = ?", (new, user_id))
    audit.record("user.disable" if new == "disabled" else "user.enable", user["username"])
    flash(f"{user['full_name']} {'disabled' if new == 'disabled' else 're-enabled'}.", "success")
    return redirect(url_for("admin.users"))


@bp.post("/users/<int:user_id>/reset-password")
@role_required("Administrator")
def reset_password(user_id: int):
    user = query("SELECT * FROM users WHERE id = ?", (user_id,), one=True)
    if user is None:
        abort(404)
    temp = secrets.token_urlsafe(9)
    execute("UPDATE users SET password_hash = ? WHERE id = ?", (generate_password_hash(temp), user_id))
    audit.record("user.password_reset", user["username"])
    rows = query("SELECT * FROM users ORDER BY status, full_name")
    counts = {r["role"]: r["n"] for r in query("SELECT role, COUNT(*) AS n FROM users WHERE status = 'active' GROUP BY role")}
    flash(f"Password for {user['username']} was reset.", "success")
    return render_template("admin/users.html", users=rows, roles=ROLES, counts=counts, temp_password=temp,
                           temp_user=user["username"])
