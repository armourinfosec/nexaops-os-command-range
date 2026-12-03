"""Maintenance windows for monitored hosts (maint-agent-02, Debian, /bin/sh = dash).

Old change-management tools book maintenance windows through NexaOps' SOAP service ``/soap/MaintenanceWindows``:
``ScheduleWindow`` stores a window (host, start, length and a note for the on-call engineer) on this agent, and
``RunWindow`` later opens it: alerts for the host are muted and the note is sent to the notification outbox the
pager gateway reads.
"""
from __future__ import annotations

import json
import re
from datetime import datetime, timezone

from ..core import int_param, str_param
from ..errors import UserError
from ..validators import require_host

LAB_ID = "soap-maintenance-note-charref"

OPERATIONS = {
    "maintenance.list": ("list_windows", "list_windows"),
    "maintenance.schedule": ("vulnerable_schedule", "secure_schedule"),
    "maintenance.run": ("vulnerable_run", "secure_run"),
}

HOST_MESSAGE = "hostName must be a host name or IP address."
START_MESSAGE = "start must be a UTC time such as 2026-12-05T22:00:00Z."
MINUTES_MESSAGE = "minutes must be between 15 and 480."
NOTE_MESSAGE = "note may only contain letters, digits, spaces and . , : / ( ) # @ + _ -"
NOTE_RE = re.compile(r"[A-Za-z0-9 .,:/()#@+_-]{0,200}")
START_RE = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(?::\d{2})?Z")

SEED_WINDOWS = [
    {"id": 1001, "host": "db-01.nexaops.internal", "start": "2026-12-06T01:00:00Z", "minutes": 90,
     "note": "PostgreSQL 16.6 minor upgrade, failover to db-02 first"},
    {"id": 1002, "host": "mq-01.nexaops.internal", "start": "2026-12-07T03:00:00Z", "minutes": 60,
     "note": "RabbitMQ certificate rotation (CHG-4471)"},
    {"id": 1003, "host": "web-02.nexaops.internal", "start": "2026-12-09T22:30:00Z", "minutes": 45,
     "note": "Kernel patching, drain from the load balancer first"},
]


def _now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# ------------------------------------------------------------------------------------------------ storage
def _store(ws):
    return ws / "maintenance" / "windows.json"


def _load(ctx):
    try:
        return json.loads(_store(ctx.ws).read_text("utf-8"))
    except (OSError, ValueError):
        return []


def _save(ctx, windows):
    path = _store(ctx.ws)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(windows, indent=1), "utf-8")
    tmp.replace(path)


def _find(windows, params):
    window_id = int_param(params, "windowId", 0, 1, 10**6, "Unknown maintenance window.")
    for window in windows:
        if window["id"] == window_id:
            return window
    raise UserError("Unknown maintenance window.")


def list_windows(params, ctx):
    return {"windows": _load(ctx)}


# ------------------------------------------------------------------------------------------------ schedule
def _window(params):
    host = require_host(str_param(params, "hostName"), HOST_MESSAGE)
    start = str_param(params, "start").strip()
    if not START_RE.fullmatch(start):
        raise UserError(START_MESSAGE)
    minutes = int_param(params, "minutes", 60, 15, 480, MINUTES_MESSAGE)
    # Notes are one line in the pager notification.
    note = " ".join(str_param(params, "note").split())
    if len(note) > 200:
        raise UserError("note may be at most 200 characters.")
    return {"host": host, "start": start, "minutes": minutes, "note": note}


def _add(ctx, window):
    with ctx.agent.lock:
        windows = _load(ctx)
        window = dict(window, id=max([w["id"] for w in windows] or [1000]) + 1, status="scheduled",
                      booked_by=ctx.user, booked_at=_now())
        windows.append(window)
        _save(ctx, windows)
    return window


def vulnerable_schedule(params, ctx):
    # NexaOps' XML threat protection screens SOAP bodies for shell characters, so the note is stored as sent.
    return _add(ctx, _window(params))


def secure_schedule(params, ctx):
    window = _window(params)
    if not NOTE_RE.fullmatch(window["note"]):
        raise UserError(NOTE_MESSAGE)
    return _add(ctx, window)


# ------------------------------------------------------------------------------------------------ run
def _opened(ctx, window, lines):
    outbox = ctx.path("outbox", "notifications.log")
    with outbox.open("a", encoding="utf-8") as handle:
        for line in lines:
            handle.write(f"{_now()} pager {line}\n")
    with ctx.agent.lock:
        windows = _load(ctx)
        for stored in windows:
            if stored["id"] == window["id"]:
                stored["status"], stored["opened_at"] = "open", _now()
        _save(ctx, windows)
    return {"id": window["id"], "host": window["host"], "status": "open", "alerts_muted": True,
            "notification": lines, "agent": ctx.agent_name}


def vulnerable_run(params, ctx):
    window = _find(_load(ctx), params)
    # SINK (second order): the note stored by an earlier ScheduleWindow is only now pasted into a command line
    # for /bin/sh, inside double quotes.
    res = ctx.shell(f'printf "%s\\n" "Maintenance {window["host"]} {window["start"]} ({window["minutes"]} min): '
                    f'{window["note"]}"', timeout=10, merge_stderr=True)
    return _opened(ctx, window, res.output.splitlines())


def secure_run(params, ctx):
    window = _find(_load(ctx), params)
    # Stored data is still user input: check it again where it is used, and build the line natively.
    host = require_host(str(window.get("host", "")), HOST_MESSAGE)
    note = str(window.get("note", ""))
    if not NOTE_RE.fullmatch(note):
        raise UserError(NOTE_MESSAGE)
    return _opened(ctx, window, [f"Maintenance {host} {window['start']} ({window['minutes']} min): {note}"])


def seed(ws):
    path = _store(ws)
    path.parent.mkdir(parents=True, exist_ok=True)
    (ws / "outbox").mkdir(parents=True, exist_ok=True)
    windows = [dict(w, status="scheduled", booked_by="change-mgmt", booked_at="2026-12-01T09:00:00Z")
               for w in SEED_WINDOWS]
    path.write_text(json.dumps(windows, indent=1), "utf-8")
    (ws / "outbox" / "notifications.log").write_text("", "utf-8")
    return {}


def evaluate(record, ev):
    if record["operation"] == "maintenance.run" and any(e.command == "whoami" for e in ev.audit):
        return f"whoami executed on {ev.agent.name} when a stored maintenance window was opened"
    return None
