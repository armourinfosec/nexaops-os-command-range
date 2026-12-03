"""Monitoring-agent SOAP service: service restart checks (health-agent-01, Debian, GNU bash 5.2).

``POST /soap/ServiceHealth`` (SOAP 1.2 only) asks the health agent whether a watched service restarted more
often in the last hour than the caller allows: ``CheckRestarts(serviceName, maxRestarts)``. After an earlier
incident the agent no longer builds command lines: it starts its check script with an argument list, one
argument per value. The script, ``scripts/restart-check.sh``, is a bash script and compares the numbers with
``[[ $count -gt $max ]]``.

bash evaluates both operands of ``-gt`` as arithmetic expressions, and an array subscript inside an arithmetic
expression is expanded first — command substitution included. ``maxRestarts`` = ``x[$(whoami)]`` therefore runs
``whoami`` although no shell ever parses the value as a command line. dash (``[ "$count" -gt "$max" ]``) answers
"Illegal number" for the same value.
"""
from __future__ import annotations

import re
from pathlib import Path

from ..core import str_param
from ..errors import UserError

LAB_ID = "soap-health-threshold-bash"

OPERATIONS = {
    "health.services": ("list_services", "list_services"),
    "health.restarts": ("vulnerable_check", "secure_check"),
}

SCRIPT = "scripts/restart-check.sh"
RESTART_LOG = "state/restarts.log"
LIMIT_RE = re.compile(r"[0-9]{1,4}")
LIMIT_RULE = "maxRestarts must be a whole number from 0 to 9999."

# Watched services and how often each restarted in the last hour (seeded on every reset).
SERVICES = {"nginx": 1, "postgresql": 0, "rabbitmq-server": 4, "node-exporter": 2, "nexaops-scheduler": 6}

CHECK_SCRIPT = """#!/bin/bash
# restart-check.sh SERVICE MAX - alert when SERVICE restarted more than MAX times in the last hour.
# Called with an argument list by the health agent; state/restarts.log holds one "<time> <service>" line per restart.
service="$1"
max="$2"
count=$(grep -c " ${service}\\$" state/restarts.log)
if [[ $count -gt $max ]]; then
  echo "ALERT ${service}: ${count} restarts in the last hour (allowed: ${max})"
  exit 2
fi
echo "OK ${service}: ${count} restarts in the last hour (allowed: ${max})"
"""


def _service(params) -> str:
    name = str_param(params, "serviceName").strip()
    if name not in SERVICES:
        raise UserError(f"serviceName must be one of the watched services: {', '.join(SERVICES)}.")
    return name


def _limit(params) -> str:
    limit = str_param(params, "maxRestarts").strip()
    if not limit:
        raise UserError("maxRestarts is required.")
    if len(limit) > 200:
        raise UserError("maxRestarts is too long.")
    return limit


def _restarts(ctx, service: str) -> int:
    log = Path(ctx.path(RESTART_LOG))
    return sum(1 for line in log.read_text().splitlines() if line.split(" ")[-1] == service)


def list_services(params, ctx):
    return {"agent": ctx.agent_name,
            "services": [{"name": name, "restarts": _restarts(ctx, name)} for name in SERVICES]}


def vulnerable_check(params, ctx):
    service, limit = _service(params), _limit(params)
    # SINK: no command line is built, the values are separate arguments. But restart-check.sh compares them with
    # [[ $count -gt $max ]] in bash, which evaluates $max as an arithmetic expression: an array subscript in it is
    # expanded, so x[$(whoami)] or x[`id`] runs a command. Errors (stderr) come back in <output>.
    res = ctx.run(["bash", SCRIPT, service, limit], timeout=10, merge_stderr=True)
    lines = [line.rstrip() for line in res.output.splitlines() if line.strip()]
    status = "ALERT" if res.returncode == 2 else "OK" if res.returncode == 0 else "ERROR"
    return {"serviceName": service, "maxRestarts": limit, "status": status, "restarts": _restarts(ctx, service),
            "exitCode": res.returncode, "agent": ctx.agent_name, "output": lines}


def secure_check(params, ctx):
    service, limit = _service(params), _limit(params)
    # The threshold must be digits only before it is used as a number, and the comparison is done here in Python:
    # no shell arithmetic ever evaluates request data.
    if not LIMIT_RE.fullmatch(limit):
        raise UserError(LIMIT_RULE)
    count, allowed = _restarts(ctx, service), int(limit)
    status = "ALERT" if count > allowed else "OK"
    line = f"{status} {service}: {count} restarts in the last hour (allowed: {allowed})"
    return {"serviceName": service, "maxRestarts": str(allowed), "status": status, "restarts": count,
            "exitCode": 2 if status == "ALERT" else 0, "agent": ctx.agent_name, "output": [line]}


def seed(ws):
    (ws / "scripts").mkdir(parents=True, exist_ok=True)
    (ws / "state").mkdir(parents=True, exist_ok=True)
    (ws / SCRIPT).write_text(CHECK_SCRIPT)
    lines = []
    for name, restarts in SERVICES.items():
        lines += [f"2026-12-03T07:{10 + 7 * i:02d}:00Z {name}" for i in range(restarts)]
    (ws / RESTART_LOG).write_text("\n".join(sorted(lines)) + "\n")
    return {}


def evaluate(record, ev):
    if record["operation"] == "health.restarts" and any(e.command == "whoami" for e in ev.audit):
        return (f"whoami executed on {ev.agent.name} while bash compared a CheckRestarts threshold "
                f"([[ $count -gt $max ]] arithmetic evaluation)")
    return None
