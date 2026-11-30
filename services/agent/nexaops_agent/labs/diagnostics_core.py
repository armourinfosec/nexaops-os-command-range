"""Network diagnostics - core probe (diag-probe-01, Debian, /bin/sh = dash).

NexaOps "Network diagnostics" runs ping or traceroute from the core probe
against a host the operator types in, and shows the tool output.
"""
from __future__ import annotations

from ..core import int_param, str_param
from ..errors import UserError
from ..validators import require_host

LAB_ID = "basic-diagnostics-separators"

OPERATIONS = {"diagnostics.run": ("vulnerable_run", "secure_run")}

TOOLS = ("ping", "traceroute")


def _common(params):
    tool = str_param(params, "tool") or "ping"
    if tool not in TOOLS:
        raise UserError("Unsupported diagnostic tool.")
    count = int_param(params, "count", 3, 1, 5, "Packet count must be between 1 and 5.")
    target = str_param(params, "target").strip()
    if not target or len(target) > 255:
        raise UserError("Enter a target host name or IP address.")
    return tool, count, target


def _result(res, ctx):
    return {
        "output": res.output,
        "exit_code": res.returncode,
        "duration_ms": res.duration_ms,
        "timed_out": res.timed_out,
        "probe": ctx.agent_name,
    }


def vulnerable_run(params, ctx):
    tool, count, target = _common(params)
    if tool == "ping":
        command = f"ping -c {count} -W 2 {target}"
    else:
        command = f"traceroute -m 8 -w 1 -q 1 {target}"
    # SINK: the operator's target is pasted into a command line that /bin/sh
    # parses, so ; && || | $( ) ` and newlines in `target` start new commands.
    res = ctx.shell(command, timeout=20, merge_stderr=True)
    return _result(res, ctx)


def secure_run(params, ctx):
    tool, count, target = _common(params)
    # Allowlist: only an IP address or an RFC 1123 host name gets through.
    target = require_host(target)
    if tool == "ping":
        argv = ["ping", "-c", str(count), "-W", "2", "--", target]
    else:
        argv = ["traceroute", "-m", "8", "-w", "1", "-q", "1", "--", target]
    # Argument vector, no shell: the target is one argument, and "--" ends
    # option parsing so it can never be read as an option either.
    res = ctx.run(argv, timeout=20, merge_stderr=True)
    return _result(res, ctx)


def seed(ws):
    return {}


def evaluate(record, ev):
    if record["operation"] != "diagnostics.run":
        return None
    if any(e.command == "whoami" for e in ev.audit):
        return f"whoami executed on {ev.agent.name} inside a diagnostics request"
    return None
