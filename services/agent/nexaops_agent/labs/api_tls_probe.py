"""Automation API TLS endpoint probe (tls-api-01, Debian, /bin/sh = dash, OpenBSD netcat).

``POST /api/v2/network/tls-probe`` checks that a TLS endpoint accepts connections before a certificate scan is
scheduled against it. NexaOps puts its edge rule set in front of the route (shell characters, command names and
long host names are refused) and then normalises the host name (NFKC, lower case) so that internationalised names
typed with full-width characters resolve. This probe trusts what arrives: the edge rules "already checked it".
"""
from __future__ import annotations

from ..core import int_param, str_param
from ..errors import UserError
from ..validators import require_host

LAB_ID = "rest-tls-probe-unicode-rules"

OPERATIONS = {"tls.probe": ("vulnerable_probe", "secure_probe")}

HOST_MESSAGE = "host must be a host name or IP address."
PORT_MESSAGE = "port must be between 1 and 65535."


def _inputs(params):
    host = str_param(params, "host").strip()
    if not host or len(host) > 253:
        raise UserError(HOST_MESSAGE)
    port = int_param(params, "port", 443, 1, 65535, PORT_MESSAGE)
    return host, port


def _result(host, port, res, ctx):
    return {"host": host, "port": port, "probe": ctx.agent_name,
            "reachable": res.returncode == 0 and not res.timed_out, "exit_code": res.returncode,
            "duration_ms": res.duration_ms, "output": res.output.splitlines()}


def vulnerable_probe(params, ctx):
    host, port = _inputs(params)
    # SINK: the host (already through the edge rules, then NFKC-normalised by NexaOps) is pasted into a command
    # line for /bin/sh. Normalisation happened after the rules: a full-width ';' is a real ';' by now.
    res = ctx.shell(f"nc -vz -w 2 {host} {port} 2>&1", timeout=10)
    return _result(host, port, res, ctx)


def secure_probe(params, ctx):
    host, port = _inputs(params)
    # The probe validates the value it is about to use (the normalised one): a host name or IP address only, and
    # netcat gets it as one argument, after "--".
    host = require_host(host, HOST_MESSAGE)
    res = ctx.run(["nc", "-vz", "-w", "2", "--", host, str(port)], timeout=10, merge_stderr=True)
    return _result(host, port, res, ctx)


def seed(ws):
    return {}


def evaluate(record, ev):
    if record["operation"] == "tls.probe" and any(e.command == "whoami" for e in ev.audit):
        return (f"whoami executed on {ev.agent.name} inside a TLS endpoint probe: the host passed the edge rules "
                "and became a command line after NFKC normalisation")
    return None
