"""Monitoring-agent SOAP service: PingHost (legacy-agent-01, Debian, /bin/sh = dash).

``POST /soap/AgentDiagnostics`` is the SOAP service the older monitoring agents and the integration scripts built
for them still call. Its ``PingHost(hostName, count)`` operation pings a host from the core datacenter; NexaOps
reads both elements from the envelope and forwards them to this probe.
"""
from __future__ import annotations

from ..core import int_param, str_param
from ..errors import UserError
from ..validators import require_host

LAB_ID = "soap-agent-ping-wsdl"

OPERATIONS = {"soap.ping": ("vulnerable_ping", "secure_ping")}

HOST_RULE = "hostName must be a host name or IP address."


def _inputs(params):
    host = str_param(params, "hostName").strip()
    if not host or len(host) > 255:
        raise UserError(HOST_RULE)
    count = int_param(params, "count", 2, 1, 5, "count must be between 1 and 5.")
    return host, count


def _result(host, res, ctx):
    return {"hostName": host, "probe": ctx.agent_name, "exitCode": res.returncode, "reachable": res.returncode == 0,
            "durationMs": res.duration_ms, "output": res.output.splitlines()}


def vulnerable_ping(params, ctx):
    host, count = _inputs(params)
    # SINK: the text of <hostName>, taken from the SOAP body, is pasted into a command line for /bin/sh, so ;, |,
    # && and a newline in it start new commands whose output comes back in <output>.
    res = ctx.shell(f"ping -c {count} -W 2 {host}", timeout=20, merge_stderr=True)
    return _result(host, res, ctx)


def secure_ping(params, ctx):
    host, count = _inputs(params)
    host = require_host(host, HOST_RULE)
    res = ctx.run(["ping", "-c", str(count), "-W", "2", "--", host], timeout=20, merge_stderr=True)
    return _result(host, res, ctx)


def seed(ws):
    return {}


def evaluate(record, ev):
    if record["operation"] == "soap.ping" and any(e.command == "whoami" for e in ev.audit):
        return f"whoami executed on {ev.agent.name} inside a PingHost call to the AgentDiagnostics SOAP service"
    return None
