"""Network diagnostics - branch edge probe (edge-gw-probe-01, Alpine, BusyBox ash).

The same NexaOps diagnostics feature can run from the Pune branch gateway, a
small Alpine Linux appliance whose /bin/sh is BusyBox ash (no bash installed).
After an earlier incident on the core probe, a stricter character filter was
added here.
"""
from __future__ import annotations

from ..core import int_param, str_param
from ..errors import UserError
from ..validators import require_host

LAB_ID = "env-posix-edge-probe"

OPERATIONS = {"diagnostics.run": ("vulnerable_run", "secure_run")}

TOOLS = ("ping", "traceroute")
BLOCKED = set(";&|`()<> \t")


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
    return {"output": res.output, "exit_code": res.returncode, "duration_ms": res.duration_ms,
            "timed_out": res.timed_out, "probe": ctx.agent_name}


def vulnerable_run(params, ctx):
    tool, count, target = _common(params)
    # Denylist of shell metacharacters (and spaces)...
    if any(ch in BLOCKED for ch in target):
        raise UserError("Target contains invalid characters.")
    if tool == "ping":
        command = f"ping -c {count} -W 2 {target}"
    else:
        command = f"tracepath -m 8 {target}"
    # SINK: ...but a newline is also a command separator for a POSIX shell, and
    # ${IFS} expands to whitespace. BusyBox ash runs this string.
    res = ctx.shell(command, timeout=20, merge_stderr=True)
    return _result(res, ctx)


def secure_run(params, ctx):
    tool, count, target = _common(params)
    target = require_host(target)  # allowlist instead of a denylist
    if tool == "ping":
        argv = ["ping", "-c", str(count), "-W", "2", target]
    else:
        argv = ["tracepath", "-m", "8", target]
    # Argument vector, no shell. The allowlist already rules out a leading "-".
    res = ctx.run(argv, timeout=20, merge_stderr=True)
    return _result(res, ctx)


def seed(ws):
    return {}


def evaluate(record, ev):
    if record["operation"] != "diagnostics.run":
        return None
    for entry in ev.audit:
        if entry.command == "id" and "-u" in entry.argv:
            return "id -u executed on the BusyBox edge probe"
    return None
