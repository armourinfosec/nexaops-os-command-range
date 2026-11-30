"""Scheduled port audit (job-runner-01, Debian, /bin/sh = dash).

Administrators define port-audit jobs in NexaOps (a target list and ports).
The scheduler runs them in the background and records only the final status
and a summary - no command output is ever shown.
"""
from __future__ import annotations

import socket
import time

from ..core import int_param
from ..errors import UserError
from ..validators import is_hostname, is_ip

LAB_ID = "blind-scheduled-port-audit"

OPERATIONS = {"audit.run": ("vulnerable_audit", "secure_audit")}

MAX_TARGETS = 32
MAX_PORTS = 16
TOTAL_BUDGET_S = 90


def _inputs(params):
    int_param(params, "job_id", 0, 0, 10**9, "The job is not valid.")
    int_param(params, "run_id", 0, 0, 10**9, "The job run is not valid.")
    targets = params.get("targets")
    ports = params.get("ports")
    if not isinstance(targets, list) or not isinstance(ports, list) or not targets or not ports:
        raise UserError("The job needs at least one target and one port.")
    targets = [str(t).strip() for t in targets if str(t).strip()][:MAX_TARGETS]
    clean_ports = []
    for port in ports[:MAX_PORTS]:
        try:
            port = int(port)
        except (TypeError, ValueError):
            raise UserError("Ports must be numbers between 1 and 65535.") from None
        if not 1 <= port <= 65535:
            raise UserError("Ports must be numbers between 1 and 65535.")
        clean_ports.append(port)
    return targets, clean_ports


def _summary(status, probes, reachable, started):
    return {"status": status, "probes": probes, "reachable": reachable,
            "duration_ms": int((time.monotonic() - started) * 1000),
            "summary": f"{reachable} of {probes} endpoints reachable"}


def vulnerable_audit(params, ctx):
    targets, ports = _inputs(params)
    started = time.monotonic()
    probes = reachable = 0
    failed = False
    for target in targets:
        for port in ports:
            if time.monotonic() - started > TOTAL_BUDGET_S:
                failed = True
                break
            # SINK: the stored target is pasted into a shell command line.
            # Output is discarded; only exit statuses feed the job result.
            res = ctx.shell(f"nc -z -w 2 {target} {port} >/dev/null 2>&1", timeout=10)
            probes += 1
            if res.timed_out or res.returncode not in (0, 1):
                failed = True
            elif res.returncode == 0:
                reachable += 1
    return _summary("failed" if failed else "succeeded", probes, reachable, started)


def secure_audit(params, ctx):
    targets, ports = _inputs(params)
    started = time.monotonic()
    probes = reachable = 0
    failed = False
    for target in targets:
        # Re-validate at execution time with a full match; the value saved in
        # the database is still untrusted.
        if not (is_ip(target) or is_hostname(target)):
            failed = True
            continue
        for port in ports:
            if time.monotonic() - started > TOTAL_BUDGET_S:
                failed = True
                break
            probes += 1
            try:  # native TCP check instead of nc
                with socket.create_connection((target, port), timeout=2):
                    reachable += 1
            except OSError:
                pass
    return _summary("failed" if failed else "succeeded", probes, reachable, started)


def seed(ws):
    return {}


def evaluate(record, ev):
    if record["operation"] != "audit.run" or record["trigger"] != "scheduler":
        return None
    if (record.get("result") or {}).get("status") != "succeeded":
        return None
    if any(e.command == "id" for e in ev.audit):
        return "id executed inside a scheduled port audit that still finished Succeeded"
    return None
