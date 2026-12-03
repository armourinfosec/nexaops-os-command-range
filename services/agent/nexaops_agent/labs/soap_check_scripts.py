"""Monitoring agent check scripts (scripts-agent-01, Debian, /bin/sh = dash) behind ``/soap/CheckScripts``.

Before a check is added to a monitoring schedule, the legacy integration validates its definition: the agent
runs the check script once with the given arguments. A check speaks through its exit status, so its standard
output is discarded; when it fails, the last lines of its error stream explain why and NexaOps returns them in
the SOAP fault's ``<detail>``. Check results are signed with a key kept beside the scripts.
"""
from __future__ import annotations

import json
import re
import secrets as _secrets

from ..core import str_param
from ..errors import UserError

LAB_ID = "soap-check-script-fault-oracle"

OPERATIONS = {
    "checks.list": ("list_checks", "list_checks"),
    "checks.validate": ("vulnerable_validate", "secure_validate"),
}

ARG_RE = re.compile(r"[A-Za-z0-9_./:=-]{1,128}")
MAX_ARGUMENTS = 8
ERROR_LINES = 5

CHECKS = {
    "log-errors": ("Fails when a log file holds more error lines than allowed.", "<log file> <max errors>", """\
[ $# -eq 2 ] || { echo "usage: log-errors <log file> <max errors>" >&2; exit 64; }
case "$2" in ''|*[!0-9]*) echo "log-errors: max errors must be a number" >&2; exit 64;; esac
[ -f "logs/$1" ] || { echo "log-errors: logs/$1: no such log" >&2; exit 66; }
count=$(grep -c ' ERROR ' "logs/$1")
echo "log-errors: $1 has $count error lines"
[ "$count" -le "$2" ] || { echo "log-errors: $1 has $count error lines (limit $2)" >&2; exit 2; }
"""),
    "backup-age": ("Fails when the newest backup of a set is older than allowed.", "<backup set> <max hours>", """\
[ $# -eq 2 ] || { echo "usage: backup-age <backup set> <max hours>" >&2; exit 64; }
case "$2" in ''|*[!0-9]*) echo "backup-age: max hours must be a number" >&2; exit 64;; esac
latest=$(ls -t "backups/$1" 2>/dev/null | head -n 1)
[ -n "$latest" ] || { echo "backup-age: no backups in backups/$1" >&2; exit 66; }
if [ -n "$(find "backups/$1/$latest" -mmin -$(( $2 * 60 )))" ]; then
  echo "backup-age: $1/$latest is recent"
else
  echo "backup-age: $1/$latest is older than $2 hours" >&2; exit 2
fi
"""),
    "disk-usage": ("Fails when a file system is fuller than allowed.", "<mount point> <max percent>", """\
[ $# -eq 2 ] || { echo "usage: disk-usage <mount point> <max percent>" >&2; exit 64; }
case "$2" in ''|*[!0-9]*) echo "disk-usage: max percent must be a number" >&2; exit 64;; esac
used=$(df -P "$1" 2>/dev/null | awk 'NR==2 {sub("%", "", $5); print $5}')
[ -n "$used" ] || { echo "disk-usage: $1: no such file system" >&2; exit 66; }
echo "disk-usage: $1 is $used% full"
[ "$used" -le "$2" ] || { echo "disk-usage: $1 is $used% full (limit $2%)" >&2; exit 2; }
"""),
}


def _index(ctx) -> dict:
    return json.loads(ctx.path("checks", "index.json").read_text("utf-8"))


def _check_name(params, ctx) -> str:
    name = str_param(params, "checkName").strip()
    if name not in _index(ctx):
        raise UserError(f"Unknown check '{name[:64]}'. ListChecks returns the installed checks.")
    return name


def _arguments(params) -> str:
    arguments = str_param(params, "arguments").strip()
    if len(arguments) > 512:
        raise UserError("arguments is too long.")
    return arguments


def list_checks(params, ctx):
    return {"checks": [{"name": name, "description": entry["description"], "arguments": entry["arguments"]}
                       for name, entry in _index(ctx).items()]}


def vulnerable_validate(params, ctx):
    name = _check_name(params, ctx)
    arguments = _arguments(params)
    # SINK: the arguments are pasted into a command line for /bin/sh. Standard output is discarded for the
    # whole command line (exec >/dev/null), so only the exit status and the error stream come back.
    res = ctx.shell(f"exec >/dev/null; sh checks/{name}.sh {arguments}", timeout=10)
    if res.returncode == 0 and not res.timed_out:
        return {"checkName": name, "valid": True}
    errors = [line for line in res.stderr.splitlines() if line.strip()][-ERROR_LINES:]
    return {"checkName": name, "valid": False, "exitCode": res.returncode, "errors": errors}


def secure_validate(params, ctx):
    name = _check_name(params, ctx)
    tokens = _arguments(params).split()
    if len(tokens) > MAX_ARGUMENTS or any(not ARG_RE.fullmatch(token) for token in tokens):
        raise UserError("arguments must be up to 8 values of letters, digits and . _ / : = - separated by spaces.")
    # Argument vector: the script gets each value as one positional parameter and no shell parses them.
    res = ctx.run(["sh", f"checks/{name}.sh", *tokens], timeout=10)
    if res.returncode == 0 and not res.timed_out:
        return {"checkName": name, "valid": True}
    # The error stream stays on the agent (logs/validate.log); the caller gets the exit status only.
    with ctx.path("logs", "validate.log").open("a", encoding="utf-8") as log:
        log.write(f"{name} {' '.join(tokens)} -> exit {res.returncode}\n{res.stderr}")
    return {"checkName": name, "valid": False, "exitCode": res.returncode, "errors": []}


def seed(ws):
    checks = ws / "checks"
    checks.mkdir(parents=True, exist_ok=True)
    index = {}
    for name, (description, arguments, body) in CHECKS.items():
        (checks / f"{name}.sh").write_text(f"#!/bin/sh\n# {name} {arguments}: {description}\n{body}")
        index[name] = {"description": description, "arguments": arguments}
    (checks / "index.json").write_text(json.dumps(index, indent=1) + "\n")
    logs = ws / "logs"
    logs.mkdir(parents=True, exist_ok=True)
    (logs / "application.log").write_text(
        "2026-11-30T08:00:02Z INFO  scheduler started (12 jobs)\n"
        "2026-11-30T08:04:11Z ERROR upstream timeout calling inventory-sync\n"
        "2026-11-30T08:15:40Z INFO  availability poll completed\n"
        "2026-11-30T09:02:19Z ERROR certificate for ldap-01 expires in 12 days\n"
        "2026-11-30T09:30:00Z INFO  report RPT-20261130-0042 generated\n"
        "2026-11-30T10:12:55Z ERROR disk usage on backup-01 above 85%\n")
    (logs / "agent.log").write_text("2026-11-30T07:59:58Z INFO  scripts-agent-01 started\n")
    for backup_set in ("operations", "databases"):
        folder = ws / "backups" / backup_set
        folder.mkdir(parents=True, exist_ok=True)
        (folder / f"{backup_set}-20261130-0300.tar.gz").write_bytes(b"\x1f\x8b\x08\x00")
    conf = ws / "conf"
    conf.mkdir(parents=True, exist_ok=True)
    key = "csk-" + _secrets.token_hex(12)
    (conf / "scripts-signing.key").write_text(key + "\n")
    (conf / "scripts.conf").write_text("# NexaOps monitoring agent - check scripts\nchecks_dir=checks\n"
                                       "result_signing=hmac-sha256\nsigning_key_file=conf/scripts-signing.key\n")
    return {"signing_key": key}


def evaluate(record, ev):
    key = ev.secrets.get("signing_key")
    if record["operation"] == "checks.validate" and key and key in json.dumps(record.get("result") or {}):
        return "The check-script signing key was returned in the error details of a failed check validation"
    return None
