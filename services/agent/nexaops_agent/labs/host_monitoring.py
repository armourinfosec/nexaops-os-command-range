"""Host availability checks (monitor-agent-01, Debian, /bin/sh = dash).

NexaOps "Host availability" can run an ad-hoc TCP check against any address
and port. The user only sees Reachable / Unreachable and the response time.
"""
from __future__ import annotations

import socket
import time
from datetime import datetime, timezone

from ..audit import numeric_args
from ..core import int_param, str_param
from ..errors import UserError
from ..validators import require_host

LAB_ID = "blind-host-monitoring-timing"

OPERATIONS = {"availability.check": ("vulnerable_check", "secure_check")}

DELAY_SECONDS = 4


def _now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _inputs(params):
    address = str_param(params, "address").strip()
    if not address or len(address) > 255:
        raise UserError("Enter an address to check.")
    port = int_param(params, "port", 22, 1, 65535, "Port must be between 1 and 65535.")
    return address, port


def vulnerable_check(params, ctx):
    address, port = _inputs(params)
    # SINK: the address is pasted into a shell command. Output is thrown away,
    # so injected commands run "blind" - only the exit status and the time the
    # check took are visible to the user.
    command = f"nc -z -w 3 {address} {port} >/dev/null 2>&1"
    res = ctx.shell(command, timeout=15)
    return {
        "reachable": res.returncode == 0 and not res.timed_out,
        "latency_ms": res.duration_ms,
        "checked_at": _now(),
    }


def secure_check(params, ctx):
    address, port = _inputs(params)
    address = require_host(address)
    # Native replacement for `nc -z`: open a TCP connection from Python.
    started = time.monotonic()
    try:
        with socket.create_connection((address, port), timeout=3):
            reachable = True
    except OSError:
        reachable = False
    return {
        "reachable": reachable,
        "latency_ms": int((time.monotonic() - started) * 1000),
        "checked_at": _now(),
    }


def seed(ws):
    return {}


def evaluate(record, ev):
    if record["operation"] != "availability.check" or record["elapsed_ms"] < DELAY_SECONDS * 1000:
        return None
    for entry in ev.audit:
        if entry.command == "sleep" and sum(numeric_args(entry)) >= DELAY_SECONDS:
            return (f"An injected sleep delayed the availability check by "
                    f"{record['elapsed_ms'] / 1000:.1f} s")
    return None
