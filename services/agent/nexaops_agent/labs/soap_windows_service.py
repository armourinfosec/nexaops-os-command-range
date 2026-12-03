"""Windows monitoring agent (win-agent-02, Windows Server Core, cmd.exe) behind ``/soap/WindowsAgent``.

The legacy monitoring-agent integration asks Windows sites for the state of a Windows service over SOAP 1.2
(``GetServiceStatus``). The agent answers with ``sc query``. It keeps the site's enrolment token in the
environment of the helper programs it starts (``NEXAOPS_SITE_TOKEN``), so site scripts can call home.

Runs only in a Windows container (see services/agent/Dockerfile.windows and deploy/windows/). The module
imports on Linux so the catalog and tests can load it, but it is not deployed there.
"""
from __future__ import annotations

import json
import re
import secrets as _secrets

from ..core import str_param
from ..errors import UserError

LAB_ID = "soap-windows-service-soap12"

OPERATIONS = {"services.status": ("vulnerable_status", "secure_status")}

TOKEN_VAR = "NEXAOPS_SITE_TOKEN"
SERVICE_RE = re.compile(r"[A-Za-z0-9_.-]{1,64}")
# The same character check as the Linux monitoring agents (POSIX shell separators and expansions).
LINUX_CHARACTERS = set(";|`$<>\n\r")
STATES = ("STOPPED", "START_PENDING", "STOP_PENDING", "RUNNING", "CONTINUE_PENDING", "PAUSE_PENDING", "PAUSED")


def _service_name(params) -> str:
    name = str_param(params, "serviceName").strip()
    if not name:
        raise UserError("serviceName is required.")
    if len(name) > 256:
        raise UserError("serviceName is too long.")
    return name


def _env(ctx) -> dict[str, str]:
    return {TOKEN_VAR: ctx.secrets.get("site_token", "")}


def _result(name, res, ctx):
    state = next((s for s in STATES if f" {s}" in res.output), "UNKNOWN")
    return {"serviceName": name, "state": state, "exitCode": res.returncode, "durationMs": res.duration_ms,
            "agent": ctx.agent_name, "output": [line.rstrip() for line in res.output.splitlines() if line.strip()]}


def vulnerable_status(params, ctx):
    name = _service_name(params)
    # Shared with the Linux agents: blocks the POSIX separators and expansions only.
    if LINUX_CHARACTERS & set(name):
        raise UserError("serviceName contains invalid characters.")
    # SINK: ctx.shell() is subprocess.run(command, shell=True) on Windows, i.e. "cmd.exe /c <command>". cmd.exe
    # expands %VARIABLES% from the environment (NEXAOPS_SITE_TOKEN is in it) and treats & && || as separators.
    res = ctx.shell(f"sc query {name}", timeout=15, merge_stderr=True, env_extra=_env(ctx))
    return _result(name, res, ctx)


def secure_status(params, ctx):
    name = _service_name(params)
    if not SERVICE_RE.fullmatch(name):
        raise UserError("serviceName must be a Windows service name (letters, digits, '.', '_' and '-').")
    # Argument vector without shell=True: CreateProcess starts sc.exe directly, so cmd.exe never parses the
    # name and nothing expands %VARIABLES%.
    res = ctx.run(["sc.exe", "query", name], timeout=15, merge_stderr=True, env_extra=_env(ctx))
    return _result(name, res, ctx)


def seed(ws):
    (ws / "conf").mkdir(parents=True, exist_ok=True)
    token = "nst-" + _secrets.token_hex(12)
    (ws / "conf" / "agent.ini").write_text("[agent]\nsite=WIN-SITE-02\nmanager=https://nexaops.internal/soap\n"
                                           f"token_env={TOKEN_VAR}\n")
    return {"site_token": token}


def evaluate(record, ev):
    token = ev.secrets.get("site_token")
    if record["operation"] == "services.status" and token and token in json.dumps(record.get("result") or {}):
        return "The site enrolment token was returned by the Windows monitoring agent in a service status reply"
    return None
