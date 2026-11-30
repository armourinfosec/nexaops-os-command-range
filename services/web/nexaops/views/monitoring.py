from __future__ import annotations

from flask import Blueprint, flash, g, redirect, render_template, request, url_for

from .. import audit
from ..auth import login_required, role_required
from ..db import execute, query, utcnow
from . import AgentError, agents, call_agent, int_or

bp = Blueprint("monitoring", __name__, url_prefix="/monitoring")

RECORD_TYPES = ["A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA", "PTR"]


def probe_options():
    options = [
        {"value": "core", "agent": "diag", "label": "Core datacenter (fra1)", "host": "diag-probe-01"},
        {"value": "edge", "agent": "edge", "label": "Pune branch edge gateway", "host": "edge-gw-probe-01"},
    ]
    if agents().configured("win"):
        options.append({"value": "windows", "agent": "win", "label": "Windows site probe", "host": "win-probe-01"})
    return options


# ---------------------------------------------------------------- availability

def _hosts_board(status: str = "", site: str = ""):
    sql = ("SELECT h.*, s.code AS site_code, s.name AS site_name FROM hosts h JOIN sites s ON s.id = h.site_id WHERE 1=1")
    args = []
    if status:
        sql += " AND h.status = ?"
        args.append(status)
    if site:
        sql += " AND s.code = ?"
        args.append(site)
    sql += " ORDER BY CASE h.status WHEN 'down' THEN 0 WHEN 'degraded' THEN 1 WHEN 'maintenance' THEN 2 ELSE 3 END, h.hostname"
    return query(sql, args)


def _render_hosts(adhoc=None, adhoc_error=None, form=None):
    status = request.args.get("status", "")
    site = request.args.get("site", "")
    hosts = _hosts_board(status, site)
    counts = {r["status"]: r["n"] for r in query("SELECT status, COUNT(*) AS n FROM hosts GROUP BY status")}
    sites = query("SELECT * FROM sites ORDER BY id")
    recent = query("SELECT c.*, h.hostname FROM host_checks c JOIN hosts h ON h.id = c.host_id"
                   " WHERE c.source != 'poller' ORDER BY c.id DESC LIMIT 8")
    return render_template("monitoring/hosts.html", hosts=hosts, counts=counts, sites=sites, status=status,
                           site=site, adhoc=adhoc, adhoc_error=adhoc_error, form=form or {"address": "", "port": "443"},
                           recent=recent)


@bp.get("/hosts")
@login_required
def hosts():
    return _render_hosts()


@bp.post("/hosts/<int:host_id>/check")
@role_required("Operator")
def check_host(host_id: int):
    host = query("SELECT * FROM hosts WHERE id = ?", (host_id,), one=True)
    if host is None:
        flash("Host not found.", "error")
        return redirect(url_for("monitoring.hosts"))
    try:
        result = call_agent("monitor", "availability.check", {"address": host["fqdn"], "port": host["management_port"]})
    except AgentError as exc:
        flash(exc.message, "error")
        return redirect(request.referrer or url_for("monitoring.hosts"))
    reachable = bool(result.get("reachable"))
    latency = result.get("latency_ms")
    now = utcnow()
    execute("INSERT INTO host_checks (host_id, checked_at, status, latency_ms, source) VALUES (?,?,?,?,?)",
            (host_id, now, "up" if reachable else "down", latency if reachable else None, "manual"))
    if host["status"] != "maintenance":
        execute("UPDATE hosts SET status = ?, latency_ms = ?, last_check_at = ? WHERE id = ?",
                ("up" if reachable else "down", latency if reachable else None, now, host_id))
    else:
        execute("UPDATE hosts SET last_check_at = ? WHERE id = ?", (now, host_id))
    audit.record("monitoring.check", f"{host['fqdn']}:{host['management_port']}",
                 "reachable" if reachable else "unreachable")
    if reachable:
        flash(f"{host['hostname']} is reachable on port {host['management_port']} ({latency} ms).", "success")
    else:
        flash(f"{host['hostname']} did not respond on port {host['management_port']}.", "warning")
    return redirect(request.referrer or url_for("monitoring.hosts"))


@bp.post("/hosts/check")
@role_required("Operator")
def adhoc_check():
    address = request.form.get("address", "")
    port_raw = request.form.get("port", "")
    form = {"address": address, "port": port_raw}
    if not address.strip():
        return _render_hosts(adhoc_error="Enter a host name or IP address.", form=form)
    port = int_or(port_raw, None, 1, 65535)
    if port is None:
        return _render_hosts(adhoc_error="Enter a port between 1 and 65535.", form=form)
    try:
        result = call_agent("monitor", "availability.check", {"address": address, "port": port})
    except AgentError as exc:
        return _render_hosts(adhoc_error=exc.message, form=form)
    audit.record("monitoring.check", f"{address}:{port}",
                 "reachable" if result.get("reachable") else "unreachable")
    host = query("SELECT id FROM hosts WHERE fqdn = ? OR hostname = ?", (address.strip(), address.strip()), one=True)
    if host:
        execute("INSERT INTO host_checks (host_id, checked_at, status, latency_ms, source) VALUES (?,?,?,?,?)",
                (host["id"], utcnow(), "up" if result.get("reachable") else "down",
                 result.get("latency_ms") if result.get("reachable") else None, "adhoc"))
    adhoc = {"address": address, "port": port, "reachable": bool(result.get("reachable")),
             "latency_ms": result.get("latency_ms"), "checked_at": result.get("checked_at") or utcnow()}
    return _render_hosts(adhoc=adhoc, form=form)


# ---------------------------------------------------------------- diagnostics

@bp.route("/diagnostics", methods=["GET", "POST"])
@role_required("Operator")
def diagnostics():
    probes = probe_options()
    form = {"probe": request.form.get("probe", "core"), "tool": request.form.get("tool", "ping"),
            "target": request.form.get("target", request.args.get("target", "")),
            "count": request.form.get("count", "3")}
    result = None
    error = None
    if request.method == "POST":
        probe = next((p for p in probes if p["value"] == form["probe"]), None)
        count = int_or(form["count"], None)
        if probe is None:
            error = "Select a probe location."
        elif form["tool"] not in ("ping", "traceroute"):
            error = "Select a diagnostic tool."
        elif not form["target"].strip():
            error = "Enter a host name or IP address."
        elif count is None:
            error = "Packet count must be a number."
        else:
            tool = form["tool"]
            if probe["agent"] == "win" and tool == "traceroute":
                tool = "tracert"
            try:
                result = call_agent(probe["agent"], "diagnostics.run",
                                    {"tool": tool, "target": form["target"], "count": count})
                result["probe_label"] = probe["label"]
                status = "failed" if result.get("timed_out") or result.get("exit_code") not in (0, None) else "completed"
                execute("INSERT INTO diagnostic_runs (username, probe, tool, target, count, status, exit_code,"
                        " duration_ms, output, created_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
                        (g.user["username"], probe["value"], form["tool"], form["target"][:255], count, status,
                         result.get("exit_code"), result.get("duration_ms"), (result.get("output") or "")[:20000],
                         utcnow()))
                audit.record("diagnostics.run", f"{form['tool']} {form['target'][:120]} ({probe['value']})")
            except AgentError as exc:
                error = exc.message
    history = query("SELECT * FROM diagnostic_runs ORDER BY id DESC LIMIT 10")
    return render_template("monitoring/diagnostics.html", probes=probes, form=form, result=result, error=error,
                           history=history)


@bp.route("/dns", methods=["GET", "POST"])
@role_required("Operator")
def dns():
    form = {"hostname": request.form.get("hostname", request.args.get("hostname", "")),
            "record_type": request.form.get("record_type", "A")}
    result = None
    error = None
    if request.method == "POST":
        if not form["hostname"].strip():
            error = "Enter a host name to look up."
        elif form["record_type"] not in RECORD_TYPES:
            error = "Select a record type."
        else:
            try:
                result = call_agent("dns", "dns.lookup",
                                    {"hostname": form["hostname"], "record_type": form["record_type"]})
                status = "completed" if result.get("exit_code") in (0, None) else "failed"
                execute("INSERT INTO dns_queries (username, hostname, record_type, status, duration_ms, output, created_at)"
                        " VALUES (?,?,?,?,?,?,?)",
                        (g.user["username"], form["hostname"][:255], form["record_type"], status,
                         result.get("duration_ms"), (result.get("output") or "")[:20000], utcnow()))
                audit.record("dns.lookup", f"{form['hostname'][:120]} ({form['record_type']})")
            except AgentError as exc:
                error = exc.message
    history = query("SELECT * FROM dns_queries ORDER BY id DESC LIMIT 10")
    return render_template("monitoring/dns.html", form=form, result=result, error=error, history=history,
                           record_types=RECORD_TYPES)


# ---------------------------------------------------------------- alerts

@bp.get("/alerts")
@login_required
def alerts():
    state = request.args.get("state", "active")
    sql = "SELECT a.*, h.hostname FROM alerts a LEFT JOIN hosts h ON h.id = a.host_id"
    if state == "active":
        sql += " WHERE a.status != 'resolved'"
    elif state in ("open", "acknowledged", "resolved"):
        sql += " WHERE a.status = ?"
    sql += (" ORDER BY CASE a.status WHEN 'open' THEN 0 WHEN 'acknowledged' THEN 1 ELSE 2 END,"
            " CASE a.severity WHEN 'critical' THEN 0 WHEN 'warning' THEN 1 ELSE 2 END, a.created_at DESC")
    rows = query(sql, (state,) if state in ("open", "acknowledged", "resolved") else ())
    return render_template("monitoring/alerts.html", alerts=rows, state=state)


@bp.post("/alerts/<int:alert_id>/acknowledge")
@role_required("Operator")
def acknowledge(alert_id: int):
    row = query("SELECT a.*, h.hostname FROM alerts a LEFT JOIN hosts h ON h.id = a.host_id WHERE a.id = ?",
                (alert_id,), one=True)
    if row and row["status"] == "open":
        execute("UPDATE alerts SET status = 'acknowledged', acknowledged_by = ?, acknowledged_at = ? WHERE id = ?",
                (g.user["username"], utcnow(), alert_id))
        audit.record("alert.acknowledge", f"{row['hostname'] or '—'}: {row['title']}")
        flash("Alert acknowledged.", "success")
    return redirect(request.referrer or url_for("monitoring.alerts"))


@bp.post("/alerts/<int:alert_id>/resolve")
@role_required("Operator")
def resolve(alert_id: int):
    row = query("SELECT a.*, h.hostname FROM alerts a LEFT JOIN hosts h ON h.id = a.host_id WHERE a.id = ?",
                (alert_id,), one=True)
    if row and row["status"] != "resolved":
        execute("UPDATE alerts SET status = 'resolved', acknowledged_by = COALESCE(acknowledged_by, ?),"
                " acknowledged_at = COALESCE(acknowledged_at, ?) WHERE id = ?",
                (g.user["username"], utcnow(), alert_id))
        audit.record("alert.resolve", f"{row['hostname'] or '—'}: {row['title']}")
        flash("Alert resolved.", "success")
    return redirect(request.referrer or url_for("monitoring.alerts"))
