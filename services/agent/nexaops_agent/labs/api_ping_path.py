"""Automation API ping (api-probe-01, Debian, /bin/sh = dash).

``GET /api/v2/diagnostics/ping/{target}`` lets scripts and CI pipelines ping a host from the core datacenter,
with the target in the URL path. NexaOps forwards the decoded path segment to this probe.
"""
from __future__ import annotations

from ..core import int_param, str_param
from ..errors import UserError
from ..validators import require_host

LAB_ID = "rest-ping-path-target"

OPERATIONS = {"api.ping": ("vulnerable_ping", "secure_ping")}


def _inputs(params):
    target = str_param(params, "target").strip()
    if not target or len(target) > 255:
        raise UserError("target must be a host name or IP address.")
    count = int_param(params, "count", 2, 1, 5, "count must be between 1 and 5.")
    return target, count


def _result(target, res, ctx):
    lines = res.output.splitlines()
    return {"target": target, "probe": ctx.agent_name, "exit_code": res.returncode, "reachable": res.returncode == 0,
            "duration_ms": res.duration_ms, "output": lines}


def vulnerable_ping(params, ctx):
    target, count = _inputs(params)
    # SINK: the path segment, already percent-decoded by the web tier, is pasted into a command line for
    # /bin/sh, so %3B (;), %7C (|), %26 (&) and %0A (newline) in the URL start new commands.
    res = ctx.shell(f"ping -c {count} -W 2 {target}", timeout=20, merge_stderr=True)
    return _result(target, res, ctx)


def secure_ping(params, ctx):
    target, count = _inputs(params)
    target = require_host(target, "target must be a host name or IP address.")
    res = ctx.run(["ping", "-c", str(count), "-W", "2", "--", target], timeout=20, merge_stderr=True)
    return _result(target, res, ctx)


def seed(ws):
    return {}


def evaluate(record, ev):
    if record["operation"] == "api.ping" and any(e.command == "whoami" for e in ev.audit):
        return f"whoami executed on {ev.agent.name} inside an Automation API ping"
    return None
