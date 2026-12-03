"""Automation API log export (logexport-api-01, Debian, GNU findutils, no shell).

``GET /api/v2/logs/exports`` lists the service log files an export would ship to the archive, chosen with two
typed settings. The retired v1 endpoint, ``GET /api/v1/logs/export?filter=...``, is still answered for clients
that never migrated: it takes a free-text file filter and hands it to ``find``.
"""
from __future__ import annotations

import fnmatch
import os
import re
import time
from datetime import datetime, timezone

from .. import seeddata
from ..core import int_param, str_param
from ..errors import UserError

LAB_ID = "rest-v1-log-export-find"

OPERATIONS = {
    "logs.export": ("export_v2", "export_v2"),
    "logs.export.v1": ("vulnerable_export_v1", "secure_export_v1"),
}

# v2: named file sets instead of free text.
PATTERNS = {"current": "*.log", "rotated": "*.log.[0-9]*", "all": "*.log*"}
# Age of each rotation generation after a reset: the live file, yesterday's, last week's.
GENERATION_AGE_S = {0: 2 * 3600, 1: 86400 + 2 * 3600, 2: 7 * 86400 + 2 * 3600}

DEFAULT_FILTER = "-name *.log"
FILTER_HELP = "filter supports -name, -iname, -mtime, -size and -type f only."
GLOB_RE = re.compile(r"[A-Za-z0-9._*?\[\]-]{1,64}")
VALUE_RE = {
    "-name": GLOB_RE,
    "-iname": GLOB_RE,
    "-mtime": re.compile(r"[+-]?\d{1,3}"),
    "-size": re.compile(r"[+-]?\d{1,7}[ckMG]?"),
    "-type": re.compile(r"f"),
}


def _logs(ctx):
    return ctx.path("logs")


def _stamp(seconds: float) -> str:
    return datetime.fromtimestamp(seconds, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# ------------------------------------------------------------------------------------------------ v2
def export_v2(params, ctx):
    pattern = str_param(params, "pattern") or "current"
    if pattern not in PATTERNS:
        raise UserError("pattern must be one of current, rotated, all.")
    days = int_param(params, "older_than_days", 0, 0, 90, "older_than_days must be between 0 and 90.")
    cutoff = time.time() - days * 86400
    root = _logs(ctx)
    files = []
    for path in sorted(root.rglob("*")):
        if not path.is_file() or not fnmatch.fnmatchcase(path.name, PATTERNS[pattern]):
            continue
        info = path.stat()
        if info.st_mtime > cutoff:
            continue
        files.append({"path": path.relative_to(ctx.ws).as_posix(), "service": path.parent.name,
                      "size_bytes": info.st_size, "modified": _stamp(info.st_mtime)})
    return {"pattern": pattern, "older_than_days": days, "files": files, "count": len(files),
            "total_bytes": sum(f["size_bytes"] for f in files)}


# ------------------------------------------------------------------------------------------------ v1
def _filter(params):
    value = str_param(params, "filter").strip() or DEFAULT_FILTER
    if len(value) > 300:
        raise UserError("filter must be 300 characters or fewer.")
    return value


def _v1_result(res):
    if res.returncode != 0 and not res.stdout.strip():
        message = (res.stderr.strip().splitlines() or [f"find exited with status {res.returncode}"])[0]
        raise UserError(f"The export failed: {message[:300]}")
    files = res.stdout.splitlines()
    return {"files": files, "count": len(files)}


def vulnerable_export_v1(params, ctx):
    value = _filter(params)
    # SINK: the filter is split on spaces and every word becomes an argument of find. find's expression
    # language includes actions, so -exec PROGRAM ARGS ; runs a program for every matching file.
    argv = ["find", "logs", "-type", "f", *value.split()]
    return _v1_result(ctx.run(argv, timeout=10))


def _allowlisted(value):
    tokens = value.split()
    if len(tokens) % 2:
        raise UserError(FILTER_HELP)
    checked = []
    for name, operand in zip(tokens[::2], tokens[1::2]):
        rule = VALUE_RE.get(name)
        if rule is None or not rule.fullmatch(operand) or operand.startswith("-") and name in ("-name", "-iname"):
            raise UserError(FILTER_HELP)
        checked += [name, operand]
    return checked


def secure_export_v1(params, ctx):
    # A grammar instead of a pass-through: tests only (no actions, operators or options), each with an
    # operand of the expected shape, run as an argument vector.
    predicates = _allowlisted(_filter(params))
    return _v1_result(ctx.run(["find", "logs", "-type", "f", *predicates], timeout=10))


def seed(ws):
    seeddata.write_service_logs(ws / "logs")
    now = time.time()
    for path in (ws / "logs").rglob("*"):
        if path.is_file():
            generation = int(path.suffix[1:]) if path.suffix[1:].isdigit() else 0
            stamp = now - GENERATION_AGE_S.get(generation, 0)
            os.utime(path, (stamp, stamp))
    return {}


def evaluate(record, ev):
    if record["operation"] == "logs.export.v1" and any(e.command == "id" for e in ev.audit):
        return f"id executed on {ev.agent.name} through the retired v1 log export filter"
    return None
