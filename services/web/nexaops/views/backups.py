from __future__ import annotations

import base64
import io

from flask import Blueprint, abort, flash, g, redirect, render_template, request, send_file, url_for

from .. import audit, library
from ..auth import role_required
from ..db import execute, query, utcnow
from . import AgentError, call_agent, int_or

bp = Blueprint("backups", __name__, url_prefix="/backups")


def run_backup_set(backup_set, username: str, client_call) -> dict:
    """Send the folder contents of a backup set to the backup agent and record the run.

    ``client_call(agent, operation, params)`` performs the agent request.
    Returns the recorded run as a dict.
    """
    docs = library.in_folder(backup_set["folder"])
    files = [{"name": d["name"], "content_b64": base64.b64encode(library.read(d)).decode()} for d in docs]
    started = utcnow()
    status, archive, size, count, message = "failed", None, None, None, ""
    try:
        res = client_call("backup", "backup.run",
                          {"set_name": backup_set["name"], "folder": backup_set["folder"], "files": files})
        archive = res.get("archive_name")
        size = res.get("size")
        count = res.get("file_count")
        message = (res.get("log") or "").strip()
        status = "succeeded" if res.get("exit_code") in (0, None) and archive else "failed"
        if status == "succeeded" and not message:
            message = "Archive created."
    except AgentError as exc:
        message = exc.message
    finished = utcnow()
    run_id = execute("INSERT INTO backup_runs (set_id, started_at, finished_at, status, archive_name, size, file_count,"
                     " triggered_by, message) VALUES (?,?,?,?,?,?,?,?,?)",
                     (backup_set["id"], started, finished, status, archive, size, count, username, message[:4000]))
    execute("UPDATE backup_sets SET last_run_at = ?, last_status = ? WHERE id = ?", (finished, status, backup_set["id"]))
    return {"id": run_id, "status": status, "archive_name": archive, "size": size, "file_count": count,
            "message": message}


@bp.get("")
@role_required("Operator")
def index():
    sets = query("SELECT b.*, (SELECT COUNT(*) FROM documents d WHERE d.folder = b.folder) AS doc_count,"
                 " (SELECT COALESCE(SUM(size),0) FROM documents d WHERE d.folder = b.folder) AS doc_bytes"
                 " FROM backup_sets b ORDER BY b.id")
    runs = query("SELECT r.*, b.name AS set_name FROM backup_runs r JOIN backup_sets b ON b.id = r.set_id"
                 " ORDER BY r.id DESC LIMIT 12")
    archives, archive_error = [], None
    try:
        archives = call_agent("backup", "backup.list", {}).get("archives") or []
    except AgentError as exc:
        archive_error = exc.message
    return render_template("backups/index.html", sets=sets, runs=runs, archives=archives,
                           archive_error=archive_error, folders=library.FOLDERS)


@bp.post("/<int:set_id>/run")
@role_required("Operator")
def run(set_id: int):
    backup_set = query("SELECT * FROM backup_sets WHERE id = ?", (set_id,), one=True)
    if backup_set is None:
        abort(404)

    def _call(agent, op, params):
        return call_agent(agent, op, params, timeout=90)

    result = run_backup_set(backup_set, g.user["username"], _call)
    audit.record("backup.run", backup_set["name"], f"{result['status']} {result['archive_name'] or ''}".strip())
    if result["status"] == "succeeded":
        flash(f"Backup of “{backup_set['name']}” completed: {result['archive_name']} "
              f"({result['file_count'] or 0} files).", "success")
    else:
        flash(f"Backup of “{backup_set['name']}” failed. See the run details for the agent log.", "error")
    return redirect(url_for("backups.run_detail", run_id=result["id"]))


@bp.get("/runs/<int:run_id>")
@role_required("Operator")
def run_detail(run_id: int):
    row = query("SELECT r.*, b.name AS set_name, b.folder, b.destination FROM backup_runs r"
                " JOIN backup_sets b ON b.id = r.set_id WHERE r.id = ?", (run_id,), one=True)
    if row is None:
        abort(404)
    return render_template("backups/run.html", run=row)


@bp.post("/sets")
@role_required("Operator")
def create_set():
    name = request.form.get("name", "").strip()
    folder = request.form.get("folder", "")
    schedule = request.form.get("schedule", "").strip() or "Manual"
    retention = int_or(request.form.get("retention_days", "14"), None, 1, 3650)
    if not name or folder not in library.FOLDERS or retention is None:
        flash("Enter a name, choose a folder and a retention between 1 and 3650 days.", "error")
        return redirect(url_for("backups.index"))
    if query("SELECT 1 FROM backup_sets WHERE name = ?", (name,), one=True):
        flash("A backup set with this name already exists.", "error")
        return redirect(url_for("backups.index"))
    execute("INSERT INTO backup_sets (name, folder, schedule, retention_days, compression, destination, enabled)"
            " VALUES (?,?,?,?,?,?,1)",
            (name, folder, schedule, retention, "gzip", f"backup-01.nexaops.internal:/srv/backup/{folder.lower()}"))
    audit.record("backup_set.create", name, f"folder={folder}")
    flash(f"Backup set “{name}” created.", "success")
    return redirect(url_for("backups.index"))


@bp.get("/archives/<path:archive_name>")
@role_required("Operator")
def archive(archive_name: str):
    try:
        res = call_agent("backup", "backup.download", {"archive_name": archive_name}, timeout=60)
    except AgentError as exc:
        flash(exc.message, "error")
        return redirect(url_for("backups.index"))
    data = base64.b64decode(res.get("content_b64") or "")
    audit.record("backup.download", archive_name)
    return send_file(io.BytesIO(data), mimetype="application/gzip", as_attachment=True,
                     download_name=res.get("archive_name") or archive_name.rsplit("/", 1)[-1])
