"""Automation API traceroute (trace-api-01, Debian, /bin/sh = dash).

``POST /api/v2/diagnostics/traceroute`` traces the route from the core datacenter to a host. NexaOps checks JSON
bodies against the operation's OpenAPI schema; the same endpoint still accepts the form and XML bodies of the
older monitoring clients. Whatever the content type, NexaOps forwards ``target`` and ``max_hops`` to this probe,
which trusts that the API layer validated them.
"""
from __future__ import annotations

from ..core import int_param, str_param
from ..errors import UserError
from ..validators import require_host

LAB_ID = "rest-traceroute-content-type"

OPERATIONS = {"api.traceroute": ("vulnerable_traceroute", "secure_traceroute")}


def _inputs(params):
    target = str_param(params, "target").strip()
    if not target or len(target) > 255:
        raise UserError("target must be a host name or IP address.")
    hops = int_param(params, "max_hops", 8, 1, 15, "max_hops must be between 1 and 15.")
    return target, hops


def _result(target, hops, res, ctx):
    return {"target": target, "max_hops": hops, "probe": ctx.agent_name, "exit_code": res.returncode,
            "duration_ms": res.duration_ms, "output": res.output.splitlines()}


def vulnerable_traceroute(params, ctx):
    target, hops = _inputs(params)
    # SINK: the probe relies on the API layer's schema check, but that check only runs for JSON bodies. A target
    # sent as a form field or an XML element reaches this /bin/sh command line unchecked.
    res = ctx.shell(f"traceroute -n -m {hops} -w 1 -q 1 {target}", timeout=30, merge_stderr=True)
    return _result(target, hops, res, ctx)


def secure_traceroute(params, ctx):
    target, hops = _inputs(params)
    # The probe checks its own input, whatever the API layer did: an IP address or an RFC 1123 host name only.
    target = require_host(target, "target must be a host name or IP address.")
    res = ctx.run(["traceroute", "-n", "-m", str(hops), "-w", "1", "-q", "1", "--", target], timeout=30,
                  merge_stderr=True)
    return _result(target, hops, res, ctx)


def seed(ws):
    return {}


def evaluate(record, ev):
    if record["operation"] == "api.traceroute" and any(e.command == "whoami" for e in ev.audit):
        return f"whoami executed on {ev.agent.name} inside an Automation API traceroute"
    return None
