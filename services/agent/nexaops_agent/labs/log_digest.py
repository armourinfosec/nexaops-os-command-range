"""Log digest (logproc-worker-01, Debian, /bin/sh = dash).

Operators save "digest rules" (a regular expression per log source) in
NexaOps. The rules are stored by the business application and only executed
later, when the scheduler runs the log digest job and sends every enabled rule
to this worker, which counts the matching lines.
"""
from __future__ import annotations

import re
import time

from .. import seeddata
from ..core import int_param
from ..errors import UserError

LAB_ID = "second-order-log-digest"

OPERATIONS = {"digest.run": ("vulnerable_digest", "secure_digest")}

SOURCES = seeddata.LOG_SOURCES
MAX_RULES = 50


def _rules(params):
    int_param(params, "digest_id", 0, 0, 10**9, "The digest run is not valid.")
    rules = params.get("rules")
    if not isinstance(rules, list):
        raise UserError("The digest rules are not valid.")
    if len(rules) > MAX_RULES:
        raise UserError(f"A digest can contain at most {MAX_RULES} rules.")
    return [r for r in rules if isinstance(r, dict)]


def _rule_id(rule):
    try:
        return int(rule.get("id"))
    except (TypeError, ValueError):
        return None


def vulnerable_digest(params, ctx):
    started = time.monotonic()
    results = []
    for rule in _rules(params):
        source = str(rule.get("source") or "")
        pattern = str(rule.get("pattern") or "")
        if source not in SOURCES:
            results.append({"rule_id": _rule_id(rule), "matches": None, "status": "error"})
            continue
        logfile = ctx.path("logs", f"{source}.log")
        # SINK (second order): `pattern` was stored earlier through the NexaOps
        # UI and is only now pasted into a shell command line, inside single
        # quotes that a quote in the pattern can close.
        command = f"grep -E -c '{pattern}' {logfile}"
        res = ctx.shell(command, timeout=10)
        try:
            matches = int(res.stdout.strip())
        except ValueError:
            matches = None
        ok = matches is not None and res.returncode in (0, 1) and not res.timed_out
        results.append({"rule_id": _rule_id(rule), "matches": matches if ok else None,
                        "status": "ok" if ok else "error"})
    return {"results": results, "duration_ms": int((time.monotonic() - started) * 1000)}


def secure_digest(params, ctx):
    started = time.monotonic()
    results = []
    for rule in _rules(params):
        source = str(rule.get("source") or "")
        pattern = str(rule.get("pattern") or "")
        # Validate again at the point of use - stored data is still user input.
        if source not in SOURCES or not pattern or len(pattern) > 200:
            results.append({"rule_id": _rule_id(rule), "matches": None, "status": "error"})
            continue
        try:
            regex = re.compile(pattern)
        except re.error:
            results.append({"rule_id": _rule_id(rule), "matches": None, "status": "error"})
            continue
        # Native matching instead of grep: the pattern is only ever data.
        with open(ctx.path("logs", f"{source}.log"), encoding="utf-8", errors="replace") as fh:
            matches = sum(1 for line in fh if regex.search(line))
        results.append({"rule_id": _rule_id(rule), "matches": matches, "status": "ok"})
    return {"results": results, "duration_ms": int((time.monotonic() - started) * 1000)}


def seed(ws):
    seeddata.write_logs(ws / "logs")
    return {}


def evaluate(record, ev):
    if record["operation"] != "digest.run" or record["trigger"] != "scheduler":
        return None
    if any(e.command == "whoami" for e in ev.audit):
        return "whoami executed while the scheduler processed a stored digest rule"
    return None
