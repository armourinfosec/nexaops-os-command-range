"""Monitoring-agent SOAP service: log rotation (rotate-agent-01, Debian, /bin/sh = dash) behind ``/soap/LogRotation``.

``ListLogs`` names the agent's logs and the archived copies, ``RotateLog(logName, suffix)`` copies a log into the
archive folder under ``<logName>.<suffix>`` (a date or a sequence number), and ``FetchArchivedLog(name)`` returns an
archived copy. NexaOps puts its XML threat protection rule set in front of the service; the agent checks the values
it receives once more before it copies anything.
"""
from __future__ import annotations

import base64
import re
import shutil
from pathlib import Path

from ..core import b64, str_param
from ..errors import UserError

LAB_ID = "soap-log-rotation-xml-encoding"

OPERATIONS = {
    "logs.list": ("list_logs", "list_logs"),
    "logs.rotate": ("vulnerable_rotate", "secure_rotate"),
    "logs.fetch": ("fetch_archived", "fetch_archived"),
}

LOGS = {
    "agent.log": [
        "2026-12-01T06:00:01Z INFO  rotate-agent-01 started (monitoring agent 3.8.2)",
        "2026-12-01T06:00:02Z INFO  log rotation policy: daily, keep 14",
        "2026-12-01T09:14:40Z WARN  syslog is 92% of its size limit",
        "2026-12-02T06:00:01Z INFO  rotated syslog -> archive/syslog.20261202",
    ],
    "nginx-access.log": [
        '10.20.0.14 - - [02/Dec/2026:08:11:02 +0000] "GET /healthz HTTP/1.1" 200 2 "-" "nexaops-monitor/4.2"',
        '10.20.0.14 - - [02/Dec/2026:08:12:02 +0000] "GET /healthz HTTP/1.1" 200 2 "-" "nexaops-monitor/4.2"',
        '10.20.3.51 - - [02/Dec/2026:08:12:44 +0000] "POST /api/v2/reports HTTP/1.1" 201 188 "-" "python-requests/2.32"',
    ],
    "syslog": [
        "Dec  2 06:00:01 rotate-agent-01 CRON[412]: (root) CMD (nexaops-agent rotate --all)",
        "Dec  2 07:30:12 rotate-agent-01 kernel: [81234.5521] eth0: link up, 10Gbps, full duplex",
        "Dec  2 08:02:55 rotate-agent-01 ntpd[201]: adjusting local clock by 0.003114s",
    ],
}
ARCHIVED = {"syslog.20261202": "syslog", "agent.log.20261201": "agent.log"}

MAX_VALUE = 80
FORBIDDEN = re.compile(r"[;|&\r\n]")
SUFFIX_RE = re.compile(r"[0-9]{1,8}|[0-9]{4}-[0-9]{2}-[0-9]{2}")
SUFFIX_RULE = "suffix must be a sequence number (up to 8 digits) or a date (YYYY-MM-DD)."


def _archive(ctx) -> Path:
    return ctx.path("archive")


def _archived(ctx) -> list[dict]:
    folder = _archive(ctx)
    return [{"name": p.name, "size": p.stat().st_size} for p in sorted(folder.iterdir()) if p.is_file()]


def list_logs(params, ctx):
    logs = [{"name": name, "size": ctx.path("logs", name).stat().st_size} for name in LOGS
            if ctx.path("logs", name).is_file()]
    return {"agent": ctx.agent_name, "logs": logs, "archived": _archived(ctx)}


def _log_name(params) -> str:
    log = str_param(params, "logName").strip()
    if log not in LOGS:
        raise UserError(f"logName must be one of the agent's logs: {', '.join(LOGS)}.")
    return log


def _suffix(params) -> str:
    suffix = str_param(params, "suffix").strip()
    if not suffix:
        raise UserError("suffix is required.")
    if len(suffix) > MAX_VALUE:
        raise UserError(f"suffix is longer than {MAX_VALUE} characters.")
    return suffix


def _rotated(ctx, log: str, archived_as: str, ok: bool) -> dict:
    path = _archive(ctx) / archived_as
    size = path.stat().st_size if "/" not in archived_as and path.is_file() else 0
    return {"logName": log, "archivedAs": archived_as, "status": "rotated" if ok else "failed", "size": size,
            "agent": ctx.agent_name}


def vulnerable_rotate(params, ctx):
    log, suffix = _log_name(params), _suffix(params)
    # The agent's own check: no command separators and no line breaks in what it is given.
    if FORBIDDEN.search(suffix):
        raise UserError("suffix may not contain ; | & or line breaks.")
    # SINK: the suffix is pasted into a command line for /bin/sh (dash). Its output is never returned, only whether
    # the copy is there afterwards; a command substitution still runs, and a redirection writes wherever it points.
    res = ctx.shell(f"cp logs/{log} archive/{log}.{suffix}", timeout=10)
    return _rotated(ctx, log, f"{log}.{suffix}", res.returncode == 0 and not res.timed_out)


def secure_rotate(params, ctx):
    log, suffix = _log_name(params), _suffix(params)
    if not SUFFIX_RE.fullmatch(suffix):
        raise UserError(SUFFIX_RULE)
    # The copy in Python: the suffix is only part of a file name inside the archive folder.
    target = _archive(ctx) / f"{log}.{suffix}"
    shutil.copyfile(ctx.path("logs", log), target)
    return _rotated(ctx, log, target.name, True)


def fetch_archived(params, ctx):
    name = str_param(params, "name").strip()
    folder = _archive(ctx).resolve()
    if not name or "/" in name or "\x00" in name or name in (".", ".."):
        raise UserError("No archived log has that name. ListLogs returns the archived copies.")
    path = (folder / name).resolve()
    if path.parent != folder or not path.is_file():
        raise UserError("No archived log has that name. ListLogs returns the archived copies.")
    data = path.read_bytes()[:256 * 1024]
    return {"name": path.name, "size": path.stat().st_size, "content_b64": b64(data)}


def seed(ws):
    logs = ws / "logs"
    logs.mkdir(parents=True, exist_ok=True)
    for name, lines in LOGS.items():
        (logs / name).write_text("".join(line + "\n" for line in lines))
    archive = ws / "archive"
    archive.mkdir(parents=True, exist_ok=True)
    for name, source in ARCHIVED.items():
        (archive / name).write_text("".join(line + "\n" for line in LOGS[source][:2]))
    return {}


UID_RE = re.compile(rb"uid=\d+\(")


def evaluate(record, ev):
    if record["operation"] != "logs.fetch":
        return None
    result = record.get("result") or {}
    content = base64.b64decode(result.get("content_b64") or "")
    if not UID_RE.search(content):
        return None
    # The id output must come from a command that really ran inside a RotateLog call.
    rotations = ev.audit_for(ev.vulnerable_records("logs.rotate"))
    if any(e.command == "id" for e in rotations):
        return (f"Archived file {result.get('name')} holding `id` output from a RotateLog call was returned by "
                "FetchArchivedLog on the LogRotation SOAP service")
    return None
