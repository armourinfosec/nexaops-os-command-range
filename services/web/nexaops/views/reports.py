from __future__ import annotations

import base64
import io
from datetime import datetime, timedelta, timezone

from flask import Blueprint, Response, flash, g, redirect, render_template, request, send_file, url_for

from .. import audit
from ..auth import login_required, role_required
from ..db import execute, query, utcnow
from . import AgentError, call_agent

bp = Blueprint("reports", __name__, url_prefix="/reports")

REPORT_TYPES = [("availability", "Availability summary"), ("incidents", "Incident review"),
                ("capacity", "Capacity outlook"), ("inventory", "Inventory snapshot")]


@bp.get("")
@login_required
def index():
    records = query("SELECT * FROM reports ORDER BY id DESC LIMIT 50")
    archive, archive_error = [], None
    try:
        archive = call_agent("report", "reports.list", {}).get("files") or []
    except AgentError as exc:
        archive_error = exc.message
    archive = sorted(archive, key=lambda f: str(f.get("modified") or ""), reverse=True)
    names = {f.get("filename") for f in archive}
    by_file = {r["filename"]: r for r in records if r["filename"]}
    return render_template("reports/index.html", records=records, archive=archive, archive_error=archive_error,
                           archived=names, by_file=by_file, types=dict(REPORT_TYPES),
                           tab=request.args.get("tab", "reports"))


@bp.route("/generate", methods=["GET", "POST"])
@role_required("Operator")
def generate():
    today = datetime.now(timezone.utc).date()
    form = {"report_type": request.form.get("report_type", "availability"),
            "period_from": request.form.get("period_from", str(today - timedelta(days=30))),
            "period_to": request.form.get("period_to", str(today - timedelta(days=1))),
            "title": request.form.get("title", "")}
    error = None
    if request.method == "POST":
        if form["report_type"] not in dict(REPORT_TYPES):
            error = "Select a report type."
        elif not form["title"].strip():
            error = "Give the report a title."
        else:
            try:
                d_from = datetime.strptime(form["period_from"], "%Y-%m-%d").date()
                d_to = datetime.strptime(form["period_to"], "%Y-%m-%d").date()
                if d_to < d_from:
                    error = "The end date must be on or after the start date."
            except ValueError:
                error = "Enter the period as YYYY-MM-DD dates."
        if error is None:
            try:
                res = call_agent("report", "reports.generate",
                                 {"report_type": form["report_type"], "period_from": form["period_from"],
                                  "period_to": form["period_to"], "title": form["title"],
                                  "requested_by": g.user["username"]}, timeout=60)
            except AgentError as exc:
                error = exc.message
            else:
                execute("INSERT INTO reports (title, report_type, period_from, period_to, format, filename, size, status,"
                        " requested_by, created_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
                        (form["title"][:200], form["report_type"], form["period_from"], form["period_to"], "txt",
                         res.get("filename"), res.get("size"), "completed", g.user["username"], utcnow()))
                audit.record("report.generate", form["title"][:120], form["report_type"])
                flash(f"Report {res.get('filename') or ''} is ready in the archive.", "success")
                return redirect(url_for("reports.index"))
    return render_template("reports/generate.html", form=form, error=error, types=REPORT_TYPES)


@bp.get("/files/<path:filename>")
@login_required
def file(filename: str):
    try:
        res = call_agent("report", "reports.download", {"filename": filename})
    except AgentError as exc:
        flash(exc.message, "error")
        return redirect(url_for("reports.index", tab="archive"))
    data = base64.b64decode(res.get("content_b64") or "")
    name = res.get("filename") or filename.rsplit("/", 1)[-1]
    audit.record("report.download", name)
    if request.args.get("download") == "1":
        return send_file(io.BytesIO(data), mimetype="text/plain", as_attachment=True, download_name=name)
    resp = Response(data, mimetype="text/plain")
    safe = "".join(c for c in name if 32 <= ord(c) < 127 and c not in '"\\') or "report.txt"
    resp.headers["Content-Disposition"] = f'inline; filename="{safe}"'
    return resp
