"""Synthetic checks (synthetic-check-01, Debian, /bin/sh = dash).

The Automation API keeps a small set of synthetic TCP checks ("is the customer portal answering on 443?").
``PATCH /api/v2/checks/{id}`` changes a check's host or port and this runner stores it; a later
``POST /api/v2/checks/{id}/run`` (from a script, a CI pipeline or the on-call engineer) runs the stored check.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone

from ..core import int_param, str_param
from ..errors import UserError
from ..validators import require_host

LAB_ID = "rest-check-method-override"

OPERATIONS = {
    "checks.list": ("list_checks", "list_checks"),
    "checks.update": ("vulnerable_update", "secure_update"),
    "checks.run": ("vulnerable_run", "secure_run"),
}

SEED_CHECKS = [
    {"id": 101, "name": "Customer portal HTTPS", "host": "web-01.nexaops.internal", "port": 443},
    {"id": 102, "name": "Primary database", "host": "db-01.nexaops.internal", "port": 5432},
    {"id": 103, "name": "Message queue", "host": "mq-01.nexaops.internal", "port": 5672},
    {"id": 104, "name": "Session cache", "host": "cache-01.nexaops.internal", "port": 6379},
]
HOST_MESSAGE = "host must be a host name or IP address."
PORT_MESSAGE = "port must be between 1 and 65535."


def _now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# ------------------------------------------------------------------------------------------------ storage
def _store(ws):
    return ws / "checks" / "checks.json"


def _load(ctx):
    try:
        return json.loads(_store(ctx.ws).read_text("utf-8"))
    except (OSError, ValueError):
        return []


def _save(ctx, checks):
    path = _store(ctx.ws)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(checks, indent=1), "utf-8")
    tmp.replace(path)


def _find(checks, params):
    check_id = int_param(params, "id", 0, 1, 10**6, "Unknown check.")
    for check in checks:
        if check["id"] == check_id:
            return check
    raise UserError("Unknown check.")


# ------------------------------------------------------------------------------------------------ list
def list_checks(params, ctx):
    return {"items": _load(ctx)}


# ------------------------------------------------------------------------------------------------ update
def _changes(params):
    changes = {}
    if params.get("name") is not None:
        name = str_param(params, "name").strip()
        if not name or len(name) > 80:
            raise UserError("name must be 1 to 80 characters.")
        changes["name"] = name
    if params.get("host") is not None:
        host = str_param(params, "host").strip()
        if not host or len(host) > 255:
            raise UserError(HOST_MESSAGE)
        changes["host"] = host
    if params.get("port") is not None:
        changes["port"] = int_param(params, "port", 0, 1, 65535, PORT_MESSAGE)
    if "enabled" in params:
        if not isinstance(params["enabled"], bool):
            raise UserError("enabled must be true or false.")
        changes["enabled"] = params["enabled"]
    return changes


def _apply(params, ctx, changes):
    with ctx.agent.lock:
        checks = _load(ctx)
        check = _find(checks, params)
        check.update(changes)
        check["updated_at"] = _now()
        check["updated_by"] = ctx.user
        _save(ctx, checks)
    return check


def vulnerable_update(params, ctx):
    # The Automation API checks PATCH bodies against its schema, so the runner stores what it receives.
    return _apply(params, ctx, _changes(params))


def secure_update(params, ctx):
    changes = _changes(params)
    if "host" in changes:
        changes["host"] = require_host(changes["host"], HOST_MESSAGE)
    return _apply(params, ctx, changes)


# ------------------------------------------------------------------------------------------------ run
def _result(check, res, ctx):
    status = "up" if res.returncode == 0 and not res.timed_out else "down"
    with ctx.agent.lock:
        checks = _load(ctx)
        for stored in checks:
            if stored["id"] == check["id"]:
                stored["last_status"], stored["last_run_at"] = status, _now()
        _save(ctx, checks)
    return {"id": check["id"], "name": check["name"], "host": check["host"], "port": check["port"],
            "status": status, "exit_code": res.returncode, "duration_ms": res.duration_ms,
            "output": res.output.splitlines(), "runner": ctx.agent_name, "checked_at": _now()}


def vulnerable_run(params, ctx):
    check = _find(_load(ctx), params)
    # SINK (second order): the host was stored by an earlier update and is only now pasted into a command
    # line for /bin/sh.
    res = ctx.shell(f"nc -z -w 2 {check['host']} {check['port']}", timeout=15, merge_stderr=True)
    return _result(check, res, ctx)


def secure_run(params, ctx):
    check = _find(_load(ctx), params)
    # Stored data is still user input: validate it again where it is used, then run nc without a shell.
    host = require_host(str(check.get("host", "")), HOST_MESSAGE)
    port = int_param(check, "port", 0, 1, 65535, PORT_MESSAGE)
    res = ctx.run(["nc", "-z", "-w", "2", "--", host, str(port)], timeout=15, merge_stderr=True)
    return _result(check, res, ctx)


def seed(ws):
    path = _store(ws)
    path.parent.mkdir(parents=True, exist_ok=True)
    checks = [dict(c, enabled=True, interval_seconds=60, updated_at=None, updated_by="system",
                   last_status=None, last_run_at=None) for c in SEED_CHECKS]
    path.write_text(json.dumps(checks, indent=1), "utf-8")
    return {}


def evaluate(record, ev):
    if record["operation"] == "checks.run" and any(e.command == "whoami" for e in ev.audit):
        return f"whoami executed on {ev.agent.name} while a stored synthetic check ran"
    return None
