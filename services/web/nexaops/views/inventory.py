from __future__ import annotations

from flask import Blueprint, abort, render_template, request

from ..auth import login_required
from ..db import query
from ..presentation import availability_chart, sparkline
from .dashboard import availability_series

bp = Blueprint("inventory", __name__, url_prefix="/inventory")


@bp.get("")
@login_required
def index():
    f = {k: request.args.get(k, "").strip() for k in ("q", "site", "environment", "status", "criticality")}
    sql = ("SELECT h.*, s.code AS site_code, s.name AS site_name FROM hosts h JOIN sites s ON s.id = h.site_id WHERE 1=1")
    args = []
    if f["q"]:
        sql += " AND (h.hostname LIKE ? OR h.fqdn LIKE ? OR h.role LIKE ? OR h.os LIKE ? OR h.tags LIKE ? OR h.owner_team LIKE ?)"
        args += [f"%{f['q']}%"] * 6
    for key, col in (("site", "s.code"), ("environment", "h.environment"), ("status", "h.status"),
                     ("criticality", "h.criticality")):
        if f[key]:
            sql += f" AND {col} = ?"
            args.append(f[key])
    sql += " ORDER BY s.id, h.hostname"
    hosts = query(sql, args)
    sites = query("SELECT * FROM sites ORDER BY id")
    totals = query("SELECT COUNT(*) AS n, SUM(cpu_cores) AS cpu, SUM(memory_gb) AS mem, SUM(disk_gb) AS disk"
                   " FROM hosts", one=True)
    return render_template("inventory/list.html", hosts=hosts, sites=sites, f=f, totals=totals)


@bp.get("/<int:host_id>")
@login_required
def detail(host_id: int):
    host = query("SELECT h.*, s.code AS site_code, s.name AS site_name, s.city, s.country FROM hosts h"
                 " JOIN sites s ON s.id = h.site_id WHERE h.id = ?", (host_id,), one=True)
    if host is None:
        abort(404)
    checks = query("SELECT * FROM host_checks WHERE host_id = ? ORDER BY checked_at DESC LIMIT 15", (host_id,))
    lat = query("SELECT latency_ms FROM host_checks WHERE host_id = ? ORDER BY checked_at DESC LIMIT 84", (host_id,))
    spark = sparkline([r["latency_ms"] for r in reversed(lat)])
    alerts = query("SELECT * FROM alerts WHERE host_id = ? ORDER BY created_at DESC LIMIT 10", (host_id,))
    chart = availability_chart(availability_series(14, host_id), width=640, height=170)
    return render_template("inventory/detail.html", host=host, checks=checks, spark=spark, alerts=alerts, chart=chart)
