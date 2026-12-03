"""Log file index for the ops console (files-gql-01, Debian, GNU findutils, no shell).

The ops console GraphQL shows a host's log files with ``host(name) { logFiles(namePattern) }``. This agent keeps
the collected log folders of every managed host under ``logs/<hostname>/`` and lists them with ``find``.
"""
from __future__ import annotations

import random
import re

from .. import seeddata
from ..core import str_param
from ..errors import UserError

LAB_ID = "graphql-host-logfiles-nested-args"

OPERATIONS = {
    "files.list": ("vulnerable_list", "secure_list"),
}

HOST_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,62}")
GLOB_RE = re.compile(r"[A-Za-z0-9._*?\[\]-]{1,64}")
DEFAULT_PATTERN = "*.log"
PATTERN_MESSAGE = "namePattern must be one file name pattern such as *.log or nginx-*.gz."

# Log folders per role keyword (a host gets syslog plus the folders of its role).
ROLE_LOGS = {
    "nginx": {"nginx": ["access.log", "error.log"]},
    "PostgreSQL": {"postgresql": ["postgresql.log"]},
    "Redis": {"redis": ["redis-server.log"]},
    "RabbitMQ": {"rabbitmq": ["rabbit.log"]},
    "Application": {"nexaops": ["app.log", "worker.log"]},
    "Prometheus": {"prometheus": ["prometheus.log"]},
    "Backup": {"restic": ["backup.log"]},
    "build": {"runner": ["jobs.log"]},
}


def _host(params):
    host = str_param(params, "host").strip().lower()
    if not HOST_RE.fullmatch(host):
        raise UserError("host must be an inventory host name.")
    return host


def _pattern(params):
    value = str_param(params, "namePattern")
    return value if value.strip() else DEFAULT_PATTERN


def _listing(host, res):
    if res.returncode != 0 and not res.stdout.strip():
        message = (res.stderr.strip().splitlines() or [f"find exited with status {res.returncode}"])[0]
        raise UserError(f"The log index could not be read: {message[:300]}")
    prefix = f"logs/{host}/"
    files = sorted(line[len(prefix):] if line.startswith(prefix) else line
                   for line in res.stdout.splitlines() if line.strip())
    return {"host": host, "files": files, "count": len(files)}


def vulnerable_list(params, ctx):
    host = _host(params)
    pattern = _pattern(params)
    if len(pattern) > 300:
        raise UserError("namePattern must be 300 characters or fewer.")
    # SINK: no shell, but the pattern is split on spaces and every word becomes an argument of find. find's
    # expression language includes actions, so -exec PROGRAM ; runs a program for every matching file.
    argv = ["find", f"logs/{host}", "-type", "f", "-name", *pattern.split()]
    return _listing(host, ctx.run(argv, timeout=10))


def secure_list(params, ctx):
    host = _host(params)
    pattern = _pattern(params).strip()
    # One operand of the expected shape, never an option, in a fixed argument vector.
    if not GLOB_RE.fullmatch(pattern) or pattern.startswith("-"):
        raise UserError(PATTERN_MESSAGE)
    return _listing(host, ctx.run(["find", f"logs/{host}", "-type", "f", "-name", pattern], timeout=10))


def seed(ws):
    rng = random.Random(36)
    for name, _site, role, *_rest in seeddata.HOSTS:
        folder = ws / "logs" / name
        folders = {"syslog": ["syslog", "auth.log"]}
        for keyword, extra in ROLE_LOGS.items():
            if keyword.lower() in role.lower():
                folders.update(extra)
        for sub, files in folders.items():
            target = folder if sub == "syslog" else folder / sub
            target.mkdir(parents=True, exist_ok=True)
            for file_name in files:
                lines = [f"2026-11-29T{6 + i // 60:02d}:{i % 60:02d}:{rng.randrange(60):02d}Z {name} {sub}: "
                         f"{rng.choice(['started', 'ok', 'reloaded', 'checkpoint complete', 'rotated'])}"
                         for i in range(40)]
                (target / file_name).write_text("\n".join(lines) + "\n", "utf-8")
                (target / f"{file_name}.1").write_text("\n".join(lines[:10]) + "\n", "utf-8")
    return {}


def evaluate(record, ev):
    if record["operation"] == "files.list" and any(e.command == "id" for e in ev.audit):
        return f"id executed on {ev.agent.name} through the log file name pattern of a host"
    return None
