"""Network diagnostics - Windows site probe (win-probe-01, Windows Server Core, cmd.exe).

Runs only in a Windows container (see services/agent/Dockerfile.windows). The
module imports on Linux so the catalog and tests can load it, but it is not
deployed there.
"""
from __future__ import annotations

import os
import subprocess

from ..core import int_param, str_param
from ..errors import UserError
from ..validators import require_host

LAB_ID = "env-windows-probe"

OPERATIONS = {"diagnostics.run": ("vulnerable_run", "secure_run")}

TOOLS = ("ping", "tracert")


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
    # Ported from the Linux probe: blocks the Linux separators only.
    if ";" in target or "|" in target:
        raise UserError("Target contains invalid characters.")
    if tool == "ping":
        command = f"ping -n {count} -w 1000 {target}"
    else:
        command = f"tracert -d -h 8 -w 1000 {target}"
    # SINK: ctx.shell() is subprocess.run(command, shell=True) on Windows - the
    # string goes to "cmd.exe /c", where & && || and ^ have meaning and ; does not.
    res = ctx.shell(command, timeout=20, merge_stderr=True)
    return _result(res, ctx)


def secure_run(params, ctx):
    tool, count, target = _common(params)
    target = require_host(target)
    if tool == "ping":
        argv = ["ping", "-n", str(count), "-w", "1000", target]
    else:
        argv = ["tracert", "-d", "-h", "8", "-w", "1000", target]
    # List form without shell=True: CreateProcess starts ping.exe directly and
    # cmd.exe never parses the target. Caveat: never do this with a .bat/.cmd
    # file - Windows always runs batch files through cmd.exe, whose quoting
    # rules subprocess cannot fully neutralise.
    res = ctx.run(argv, timeout=20, merge_stderr=True)
    return _result(res, ctx)


def _whoami() -> str:
    if os.name != "nt":
        return ""
    try:
        out = subprocess.run(["whoami"], capture_output=True, text=True, timeout=10).stdout
    except (OSError, subprocess.SubprocessError):
        out = ""
    return out.strip().lower() or (os.environ.get("USERDOMAIN", "") + "\\" + os.environ.get("USERNAME", "")).lower()


def seed(ws):
    return {"whoami": _whoami()}


def evaluate(record, ev):
    expected = ev.secrets.get("whoami")
    output = ((record.get("result") or {}).get("output") or "").lower()
    if record["operation"] == "diagnostics.run" and expected and expected in output:
        return f"whoami output ({expected}) was returned by the Windows probe"
    return None
