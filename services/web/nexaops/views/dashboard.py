from __future__ import annotations

from datetime import datetime, timedelta, timezone

from flask import Blueprint, g, redirect, render_template, request, url_for

from ..auth import has_role, login_required
from ..db import query
from ..presentation import availability_chart

bp = Blueprint("dashboard", __name__)


@bp.get("/")
def root():
    if g.get("user"):
        return redirect(url_for("dashboard.index"))
    return redirect(url_for("auth.login"))


def availability_series(days: int = 14, host_id: int | None = None):
    since = (datetime.now(timezone.utc) - timedelta(days=days - 1)).strftime("%Y-%m-%d 00:00:00")
    args = [since]
    extra = ""
    if host_id is not None:
        extra = " AND host_id = ?"
        args.append(host_id)
    rows = query(
        "SELECT substr(checked_at, 1, 10) AS day,"
        " SUM(CASE WHEN status IN ('up','degraded') THEN 1 ELSE 0 END) AS ok,"
        " SUM(CASE WHEN status = 'maintenance' THEN 0 ELSE 1 END) AS total"
        " FROM host_checks WHERE checked_at >= ?" + extra + " GROUP BY day ORDER BY day", args)
    by_day = {r["day"]: (100.0 * r["ok"] / r["total"]) if r["total"] else None for r in rows}
    today = datetime.now(timezone.utc).date()
    series = []
    for i in range(days - 1, -1, -1):
        d = today - timedelta(days=i)
        series.append((d.strftime("%d %b"), by_day.get(d.strftime("%Y-%m-%d"))))
    return series


@bp.get("/dashboard")
@login_required
def index():
    counts = {r["status"]: r["n"] for r in query("SELECT status, COUNT(*) AS n FROM hosts GROUP BY status")}
    total_hosts = sum(counts.values())
    alerts_open = query("SELECT COUNT(*) AS n FROM alerts WHERE status = 'open'", one=True)["n"]
    alerts_critical = query("SELECT COUNT(*) AS n FROM alerts WHERE status = 'open' AND severity = 'critical'", one=True)["n"]
    since = (datetime.now(timezone.utc) - timedelta(days=7)).strftime("%Y-%m-%d %H:%M:%S")
    jr = query("SELECT SUM(status = 'succeeded') AS ok, COUNT(*) AS n FROM job_runs"
               " WHERE status IN ('succeeded','failed') AND COALESCE(finished_at, queued_at) >= ?", (since,), one=True)
    job_rate = round(100.0 * (jr["ok"] or 0) / jr["n"], 1) if jr and jr["n"] else None
    storage = query("SELECT COALESCE(SUM(size),0) AS bytes, COUNT(*) AS n FROM documents", one=True)
    series = availability_series(14)
    valid = [v for _, v in series if v is not None]
    avg_avail = round(sum(valid) / len(valid), 2) if valid else None
    alerts = query("SELECT a.*, h.hostname FROM alerts a LEFT JOIN hosts h ON h.id = a.host_id"
                   " WHERE a.status != 'resolved' ORDER BY CASE a.severity WHEN 'critical' THEN 0"
                   " WHEN 'warning' THEN 1 ELSE 2 END, a.created_at DESC LIMIT 6")
    runs = query("SELECT r.*, j.name AS job_name, j.job_type FROM job_runs r JOIN scheduled_jobs j ON j.id = r.job_id"
                 " ORDER BY r.id DESC LIMIT 7")
    activity = query("SELECT * FROM audit_log ORDER BY id DESC LIMIT 8")
    sites = query("SELECT s.code, s.name, s.city, COUNT(h.id) AS hosts,"
                  " SUM(h.status = 'up') AS up, SUM(h.status = 'down') AS down,"
                  " SUM(h.status = 'degraded') AS degraded, SUM(h.status = 'maintenance') AS maint"
                  " FROM sites s LEFT JOIN hosts h ON h.site_id = s.id GROUP BY s.id ORDER BY s.id")
    return render_template("dashboard.html", counts=counts, total_hosts=total_hosts, alerts_open=alerts_open,
                           alerts_critical=alerts_critical, job_rate=job_rate, storage=storage,
                           chart=availability_chart(series), avg_avail=avg_avail, alerts=alerts, runs=runs,
                           activity=activity, sites=sites)


@bp.get("/search")
@login_required
def search():
    q = request.args.get("q", "").strip()
    results = {"hosts": [], "documents": [], "jobs": [], "users": []}
    if q:
        like = f"%{q}%"
        results["hosts"] = query("SELECT h.*, s.code AS site_code FROM hosts h JOIN sites s ON s.id = h.site_id"
                                 " WHERE h.hostname LIKE ? OR h.fqdn LIKE ? OR h.role LIKE ? OR h.tags LIKE ?"
                                 " OR h.ip_address LIKE ? ORDER BY h.hostname LIMIT 25", (like,) * 5)
        if has_role("Operator"):
            results["documents"] = query("SELECT * FROM documents WHERE name LIKE ? OR description LIKE ?"
                                         " ORDER BY name LIMIT 25", (like, like))
        if has_role("Administrator"):
            results["jobs"] = query("SELECT * FROM scheduled_jobs WHERE name LIKE ? OR description LIKE ? LIMIT 25",
                                    (like, like))
            results["users"] = query("SELECT * FROM users WHERE username LIKE ? OR full_name LIKE ? LIMIT 25",
                                     (like, like))
    return render_template("search.html", q=q, results=results)
