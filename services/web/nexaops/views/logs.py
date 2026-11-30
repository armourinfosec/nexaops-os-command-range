from __future__ import annotations

import json
import re

from flask import Blueprint, abort, flash, g, redirect, render_template, request, url_for

from .. import audit
from ..auth import role_required
from ..db import execute, query, utcnow
from . import AgentError, call_agent, int_or

bp = Blueprint("logs", __name__, url_prefix="/logs")

SOURCES = [("application", "Application services"), ("auth", "Authentication (sshd, sudo, directory)"),
           ("network", "Network devices"), ("backup", "Backup and storage")]
SEVERITIES = ["high", "medium", "low"]
LIMITS = [10, 25, 50, 100, 200]


@bp.get("")
@role_required("Operator")
def search():
    keyword = request.args.get("keyword", "")
    source = request.args.get("source", "application")
    limit = int_or(request.args.get("limit", "50"), 50)
    result = None
    error = None
    if "keyword" in request.args:
        if not keyword.strip():
            error = "Enter a keyword to search for."
        elif source not in dict(SOURCES):
            error = "Select a log source."
        else:
            try:
                result = call_agent("logsearch", "logs.search", {"keyword": keyword, "source": source, "limit": limit})
                audit.record("logs.search", f"{source}: {keyword[:120]}")
            except AgentError as exc:
                error = exc.message
    return render_template("logs/search.html", keyword=keyword, source=source, limit=limit, sources=SOURCES,
                           limits=LIMITS, result=result, error=error)


# ---------------------------------------------------------------- digest rules

def _digest_job():
    return query("SELECT * FROM scheduled_jobs WHERE job_type = 'log_digest' ORDER BY enabled DESC, id LIMIT 1", one=True)


def _validate_rule(form):
    errors = {}
    if not form["name"].strip():
        errors["name"] = "Give the rule a name."
    if form["source"] not in dict(SOURCES):
        errors["source"] = "Select a log source."
    if form["severity"] not in SEVERITIES:
        errors["severity"] = "Select a severity."
    if not form["pattern"]:
        errors["pattern"] = "Enter a match pattern."
    elif len(form["pattern"]) > 300:
        errors["pattern"] = "Patterns are limited to 300 characters."
    else:
        try:
            re.compile(form["pattern"])
        except re.error as exc:
            errors["pattern"] = f"This is not a valid regular expression ({exc.msg})."
    return errors


def _rule_form():
    return {"name": request.form.get("name", "").strip(), "source": request.form.get("source", "application"),
            "pattern": request.form.get("pattern", ""), "severity": request.form.get("severity", "medium"),
            "enabled": request.form.get("enabled") == "on"}


def _digest_context():
    rules = query("SELECT * FROM log_digest_rules ORDER BY id")
    runs = query("SELECT d.*, r.status AS job_status FROM digest_runs d LEFT JOIN job_runs r ON r.id = d.job_run_id"
                 " ORDER BY d.id DESC LIMIT 8")
    latest = {}
    if runs:
        try:
            latest = {r["rule_id"]: r for r in json.loads(runs[0]["results_json"] or "[]")}
        except ValueError:
            latest = {}
    job = _digest_job()
    pending = []
    if job:
        pending = query("SELECT * FROM job_runs WHERE job_id = ? AND status IN ('queued','running') ORDER BY id",
                        (job["id"],))
    return {"rules": rules, "runs": runs, "latest": latest, "job": job, "pending": pending,
            "sources": SOURCES, "severities": SEVERITIES}


@bp.get("/digests")
@role_required("Operator")
def digests():
    return render_template("logs/digests.html", errors={}, form={"name": "", "source": "auth", "pattern": "",
                                                                  "severity": "medium", "enabled": True},
                           **_digest_context())


@bp.post("/digests")
@role_required("Operator")
def create_rule():
    form = _rule_form()
    errors = _validate_rule(form)
    if errors:
        return render_template("logs/digests.html", errors=errors, form=form, **_digest_context()), 400
    rid = execute("INSERT INTO log_digest_rules (name, source, pattern, severity, enabled, created_by, created_at)"
                  " VALUES (?,?,?,?,?,?,?)",
                  (form["name"], form["source"], form["pattern"], form["severity"], 1 if form["enabled"] else 0,
                   g.user["username"], utcnow()))
    audit.record("digest_rule.create", f"#{rid} {form['name']}", f"source={form['source']}")
    flash(f"Rule “{form['name']}” saved. It will be included in the next digest.", "success")
    return redirect(url_for("logs.digests"))


@bp.route("/digests/<int:rule_id>/edit", methods=["GET", "POST"])
@role_required("Operator")
def edit_rule(rule_id: int):
    rule = query("SELECT * FROM log_digest_rules WHERE id = ?", (rule_id,), one=True)
    if rule is None:
        abort(404)
    errors = {}
    form = {"name": rule["name"], "source": rule["source"], "pattern": rule["pattern"], "severity": rule["severity"],
            "enabled": bool(rule["enabled"])}
    if request.method == "POST":
        form = _rule_form()
        errors = _validate_rule(form)
        if not errors:
            execute("UPDATE log_digest_rules SET name = ?, source = ?, pattern = ?, severity = ?, enabled = ?,"
                    " updated_at = ? WHERE id = ?",
                    (form["name"], form["source"], form["pattern"], form["severity"], 1 if form["enabled"] else 0,
                     utcnow(), rule_id))
            audit.record("digest_rule.update", f"#{rule_id} {form['name']}")
            flash("Rule updated.", "success")
            return redirect(url_for("logs.digests"))
    return render_template("logs/digest_form.html", rule=rule, form=form, errors=errors, sources=SOURCES,
                           severities=SEVERITIES)


@bp.post("/digests/<int:rule_id>/delete")
@role_required("Operator")
def delete_rule(rule_id: int):
    rule = query("SELECT * FROM log_digest_rules WHERE id = ?", (rule_id,), one=True)
    if rule:
        execute("DELETE FROM log_digest_rules WHERE id = ?", (rule_id,))
        audit.record("digest_rule.delete", f"#{rule_id} {rule['name']}")
        flash("Rule deleted.", "success")
    return redirect(url_for("logs.digests"))


@bp.post("/digests/run")
@role_required("Operator")
def run_digest():
    job = _digest_job()
    if job is None:
        flash("No log digest job is configured. Ask an administrator to create one.", "error")
        return redirect(url_for("logs.digests"))
    run_id = execute("INSERT INTO job_runs (job_id, queued_at, status, triggered_by) VALUES (?,?,?,?)",
                     (job["id"], utcnow(), "queued", g.user["username"]))
    audit.record("job.run_now", job["name"], f"run #{run_id}")
    flash("Digest generation queued. Results appear here when the job runner has processed it.", "info")
    return redirect(url_for("logs.digests"))


@bp.get("/digests/runs/<int:run_id>")
@role_required("Operator")
def digest_run(run_id: int):
    run = query("SELECT * FROM digest_runs WHERE id = ?", (run_id,), one=True)
    if run is None:
        abort(404)
    try:
        results = json.loads(run["results_json"] or "[]")
    except ValueError:
        results = []
    rules = {r["id"]: r for r in query("SELECT * FROM log_digest_rules")}
    return render_template("logs/digest_run.html", run=run, results=results, rules=rules)
