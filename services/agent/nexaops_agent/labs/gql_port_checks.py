"""Port checks for the ops console (portcheck-gql-01, Debian, /bin/sh = dash, OpenBSD netcat).

The ops console GraphQL answers ``portOpen(host, port)`` with a plain true or false: this agent runs a TCP connect
test and reports whether it succeeded, nothing else. The same agent guards the site's maintenance switch:
``unlockMaintenance(pin)`` opens a maintenance session when the six-digit PIN kept in ``conf/maintenance.pin`` is
given. NexaOps never shows the PIN, and five wrong PINs lock the switch until the agent is reset.
"""
from __future__ import annotations

import json
import secrets as random_source
from datetime import datetime, timedelta, timezone

from ..core import int_param, str_param
from ..errors import UserError
from ..validators import require_host

LAB_ID = "graphql-port-check-aliases"

OPERATIONS = {
    "ports.check": ("vulnerable_check", "secure_check"),
    "maintenance.unlock": ("unlock", "unlock"),
}

HOST_MESSAGE = "host must be a host name or IP address."
PORT_MESSAGE = "port must be between 1 and 65535."
PIN_MESSAGE = "pin must be six digits."
MAX_ATTEMPTS = 5
SESSION_MINUTES = 30


def _now():
    return datetime.now(timezone.utc)


def _stamp(moment):
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


# ------------------------------------------------------------------------------------------------ port checks
def _port(params):
    return int_param(params, "port", 0, 1, 65535, PORT_MESSAGE)


def _answer(host, port, res):
    return {"host": host, "port": port, "open": res.returncode == 0 and not res.timed_out,
            "checked_at": _stamp(_now())}


def vulnerable_check(params, ctx):
    host = str_param(params, "host").strip()
    if not host:
        raise UserError(HOST_MESSAGE)
    port = _port(params)
    # SINK: the host is pasted into a command line for /bin/sh. Only the exit status comes back (open or not),
    # so whatever else runs is invisible - except through that one bit.
    res = ctx.shell(f"nc -z -w 1 {host} {port}", timeout=10)
    return _answer(host, port, res)


def secure_check(params, ctx):
    host = require_host(str_param(params, "host"), HOST_MESSAGE)
    port = _port(params)
    res = ctx.run(["nc", "-z", "-w", "1", "--", host, str(port)], timeout=10)
    return _answer(host, port, res)


# ------------------------------------------------------------------------------------------------ maintenance
def _attempts_path(ctx):
    return ctx.path("conf", "unlock-attempts.json")


def _attempts(ctx):
    try:
        return json.loads(_attempts_path(ctx).read_text("utf-8"))
    except (OSError, ValueError):
        return {"failed": 0, "unlocked_at": None}


def unlock(params, ctx):
    pin = str_param(params, "pin").strip()
    if len(pin) != 6 or not pin.isdigit():
        raise UserError(PIN_MESSAGE)
    with ctx.agent.lock:
        state = _attempts(ctx)
        if state["failed"] >= MAX_ATTEMPTS:
            raise UserError(f"The maintenance switch is locked after {MAX_ATTEMPTS} wrong PINs. "
                            "Ask an administrator to reset the agent.")
        expected = ctx.path("conf", "maintenance.pin").read_text("utf-8").strip()
        if not random_source.compare_digest(pin, expected):
            state["failed"] += 1
            _attempts_path(ctx).write_text(json.dumps(state), "utf-8")
            left = MAX_ATTEMPTS - state["failed"]
            raise UserError(f"Wrong maintenance PIN. {left} attempt{'s' if left != 1 else ''} left.")
        now = _now()
        state["unlocked_at"] = _stamp(now)
        _attempts_path(ctx).write_text(json.dumps(state), "utf-8")
    return {"unlocked": True, "agent": ctx.agent_name, "session_until": _stamp(now + timedelta(minutes=SESSION_MINUTES)),
            "opened_by": ctx.user}


def seed(ws):
    conf = ws / "conf"
    conf.mkdir(parents=True, exist_ok=True)
    pin = f"{random_source.randbelow(10**6):06d}"
    (conf / "maintenance.pin").write_text(pin + "\n", "utf-8")
    (conf / "unlock-attempts.json").write_text(json.dumps({"failed": 0, "unlocked_at": None}), "utf-8")
    return {"maintenance_pin": pin}


def evaluate(record, ev):
    # The PIN is never returned by any operation: giving it correctly proves it was read one bit at a time.
    result = record.get("result") or {}
    if record["operation"] == "maintenance.unlock" and record["status"] == "ok" and result.get("unlocked"):
        return (f"the maintenance PIN of {ev.agent.name}, never shown by NexaOps, was recovered from port check "
                "answers and opened a maintenance session")
    return None
