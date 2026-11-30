"""Administrative maintenance (maint-agent-01, Debian, GNU bash).

NexaOps "Maintenance" lets administrators rotate service logs, purge cached
temporary files, rebuild the log search index and verify configuration. The
maintenance tooling on this node is driven through bash; users only see a
completed / failed message.
"""
from __future__ import annotations

import json
import time
from datetime import datetime, timezone

from .. import seeddata
from ..core import int_param, str_param
from ..errors import UserError

LAB_ID = "env-bash-maintenance"

OPERATIONS = {"maintenance.run": ("vulnerable_maintenance", "secure_maintenance")}

TASKS = ("rotate_logs", "purge_temp", "rebuild_index", "verify_config")
SERVICES = tuple(seeddata.SERVICE_LOGS)
BLOCKED = set(" \t\r\n$`|&<>\\'\"")


def _task(params):
    task = str_param(params, "task") or "rotate_logs"
    if task not in TASKS:
        raise UserError("Unknown maintenance task.")
    return task


def _days(params):
    return int_param(params, "retention_days", 7, 1, 90, "Retention must be between 1 and 90 days.")


def _done(status, message, started):
    return {"status": status, "message": message, "duration_ms": int((time.monotonic() - started) * 1000)}


def _other_task(task, params, ctx, started):
    """Tasks implemented natively in Python (identical in both versions)."""
    if task == "purge_temp":
        days = _days(params)
        cache = ctx.path("cache")
        cutoff = time.time() - days * 86400
        removed = 0
        for item in cache.glob("*"):
            if item.is_file() and item.stat().st_mtime < cutoff:
                item.unlink()
                removed += 1
        return _done("completed", f"Purged {removed} cached file(s) older than {days} day(s).", started)
    if task == "rebuild_index":
        index = {}
        for service in SERVICES:
            index[service] = sorted(p.name for p in ctx.path("logs", service).glob("*.log*"))
        ctx.path("index.json").write_text(json.dumps(index, indent=1))
        files = sum(len(v) for v in index.values())
        return _done("completed", f"Search index rebuilt ({files} log files in {len(index)} services).", started)
    missing = [s for s in SERVICES if not ctx.path("logs", s).is_dir()]
    if missing:
        return _done("failed", "Configuration check failed: missing " + ", ".join(missing) + ".", started)
    return _done("completed", f"Configuration verified for {len(SERVICES)} services.", started)


def vulnerable_maintenance(params, ctx):
    started = time.monotonic()
    task = _task(params)
    if task != "rotate_logs":
        return _other_task(task, params, ctx, started)
    service = str_param(params, "service").strip()
    if not service:
        raise UserError("Select a service.")
    # Character denylist: no whitespace, quotes, $, backticks, pipes, & or redirects.
    if any(ch in BLOCKED for ch in service) or len(service) > 64:
        raise UserError("Service name contains invalid characters.")
    days = _days(params)
    # SINK: the service name is pasted into a command line run by bash. bash
    # expands {a,b} braces into separate words, which the denylist forgot.
    command = f"nxo-logrotate --service {service} --keep {days}"
    res = ctx.shell(command, shell="/bin/bash", timeout=10)
    if res.returncode == 0:
        return _done("completed", f"Log rotation completed for {service}.", started)
    return _done("failed", f"Log rotation failed for {service} (exit code {res.returncode}).", started)


def secure_maintenance(params, ctx):
    started = time.monotonic()
    task = _task(params)
    if task != "rotate_logs":
        return _other_task(task, params, ctx, started)
    service = str_param(params, "service").strip()
    # Allowlist of known services instead of a character denylist.
    if service not in SERVICES:
        raise UserError("Select one of the managed services.")
    days = _days(params)
    # Argument vector: no bash, so no expansion of any kind.
    res = ctx.run(["nxo-logrotate", "--service", service, "--keep", str(days)], timeout=10)
    if res.returncode == 0:
        return _done("completed", f"Log rotation completed for {service}.", started)
    return _done("failed", f"Log rotation failed for {service} (exit code {res.returncode}).", started)


def seed(ws):
    seeddata.write_service_logs(ws / "logs")
    cache = ws / "cache"
    cache.mkdir(parents=True, exist_ok=True)
    import os

    for n in range(12):
        item = cache / f"render-{n:03d}.tmp"
        item.write_text("cached fragment\n")
        age = (n + 1) * 2 * 86400
        stamp = datetime.now(timezone.utc).timestamp() - age
        os.utime(item, (stamp, stamp))
    return {}


def evaluate(record, ev):
    if record["operation"] != "maintenance.run":
        return None
    for entry in ev.audit:
        if entry.command == "uname" and "-a" in entry.argv:
            return "uname -a executed through bash brace expansion in a maintenance task"
    return None
