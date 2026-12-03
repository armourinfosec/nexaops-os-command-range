"""Automation API report schedules (sched-api-01, Debian, /bin/sh = dash).

Scheduled reports are packed into a dated archive every night: the scheduler goes into the export folder and runs
``tar`` over the report folder, writing the archive under the schedule's ``archiveName``. Scripts list schedules
(``GET /api/v2/reports/schedules``) and download finished archives (``GET /api/v2/reports/exports/{file}``); the
ops console runs a schedule on demand (GraphQL ``runReportSchedule``). The console's own front end renames a
schedule's archive with ``PATCH /api/v2/reports/schedules/{id}`` (JSON merge patch), a route the API reference
never listed. Archives are signed for the delivery partner with a key kept beside the scheduler's configuration.
"""
from __future__ import annotations

import json
import re
import secrets as _secrets
from datetime import datetime, timezone
from pathlib import Path

from ..core import b64, str_param
from ..errors import UserError

LAB_ID = "rest-report-schedule-patch-chain"

OPERATIONS = {
    "schedules.list": ("list_schedules", "list_schedules"),
    "schedules.update": ("vulnerable_update", "secure_update"),
    "schedules.run": ("vulnerable_run", "secure_run"),
    "exports.list": ("list_exports", "list_exports"),
    "exports.get": ("download_export", "download_export"),
}

SCHEDULES_FILE = "state/schedules.json"
KEY_FILE = "conf/delivery.key"
ID_RE = re.compile(r"RS-\d{4}")
NAME_RE = re.compile(r"[A-Za-z0-9 ()/.,:+-]{1,80}")
# Secure build: an archive name is a short lower-case slug ending in .tar.gz, nothing else.
ARCHIVE_RE = re.compile(r"[a-z0-9-]{1,40}\.tar\.gz")
ARCHIVE_RULE = "archiveName must be 1 to 40 lower-case letters, digits or - followed by .tar.gz."

SCHEDULES = [
    {"id": "RS-2041", "name": "Weekly capacity", "report": "capacity", "cron": "Mon 06:00 UTC",
     "archiveName": "weekly-capacity.tar.gz", "owner": "marcus.chen"},
    {"id": "RS-2042", "name": "Monthly availability", "report": "availability", "cron": "1st 05:30 UTC",
     "archiveName": "monthly-availability.tar.gz", "owner": "marcus.chen"},
    {"id": "RS-2043", "name": "Quarterly incidents", "report": "incidents", "cron": "Jan/Apr/Jul/Oct 1st 07:00 UTC",
     "archiveName": "quarterly-incidents.tar.gz", "owner": "dana.whitfield"},
]

REPORTS = {
    "capacity.txt": "NexaOps capacity report - FRA1\nCPU p95 61%  memory p95 72%  storage 68%\n",
    "availability.txt": "NexaOps availability report - November 2026\nFleet availability 99.94%\n",
    "incidents.txt": "NexaOps incident summary - Q4 2026\nP1: 0  P2: 3  P3: 11\n",
}


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _load(ctx) -> list[dict]:
    return json.loads(ctx.path(SCHEDULES_FILE).read_text("utf-8"))


def _save(ctx, items: list[dict]) -> None:
    ctx.path(SCHEDULES_FILE).write_text(json.dumps(items, indent=1), "utf-8")


def _find(items: list[dict], params) -> dict:
    wanted = str_param(params, "id").strip().upper()
    if not ID_RE.fullmatch(wanted):
        raise UserError("Unknown report schedule.")
    for item in items:
        if item["id"] == wanted:
            return item
    raise UserError("Unknown report schedule.")


def list_schedules(params, ctx):
    return {"items": _load(ctx)}


def _changes(params) -> dict:
    changes = {}
    if "name" in params:
        name = str_param(params, "name").strip()
        if not NAME_RE.fullmatch(name):
            raise UserError("name must be 1 to 80 letters, digits, spaces or ( ) / . , : + -.")
        changes["name"] = name
    if "archiveName" in params:
        changes["archiveName"] = str_param(params, "archiveName").strip()
    if not changes:
        raise UserError("Send name or archiveName to change.")
    return changes


def vulnerable_update(params, ctx):
    items = _load(ctx)
    item = _find(items, params)
    changes = _changes(params)
    archive = changes.get("archiveName")
    # The console's rename only ever checked the suffix: the archive must stay a .tar.gz.
    if archive is not None and (not archive.endswith(".tar.gz") or len(archive) > 120):
        raise UserError("archiveName must end in .tar.gz (120 characters at most).")
    item.update(changes, updatedBy=ctx.user, updatedAt=_now())
    _save(ctx, items)
    return item


def secure_update(params, ctx):
    items = _load(ctx)
    item = _find(items, params)
    changes = _changes(params)
    if "archiveName" in changes and not ARCHIVE_RE.fullmatch(changes["archiveName"]):
        raise UserError(ARCHIVE_RULE)
    item.update(changes, updatedBy=ctx.user, updatedAt=_now())
    _save(ctx, items)
    return item


def _finish(ctx, items, item, ok: bool) -> dict:
    item["lastRun"] = {"at": _now(), "status": "ok" if ok else "failed", "by": ctx.user}
    _save(ctx, items)
    return {"id": item["id"], "status": item["lastRun"]["status"], "archiveName": item["archiveName"],
            "finishedAt": item["lastRun"]["at"]}


def vulnerable_run(params, ctx):
    items = _load(ctx)
    item = _find(items, params)
    archive = item["archiveName"]
    # SINK: the stored archive name (renamed earlier through PATCH) is pasted into a command line for /bin/sh.
    # Only the status comes back; whatever the command line writes into exports/ can be downloaded later.
    res = ctx.shell(f"cd exports && tar -czf {archive} -C ../reports .", timeout=20)
    return _finish(ctx, items, item, res.returncode == 0 and not res.timed_out)


def secure_run(params, ctx):
    items = _load(ctx)
    item = _find(items, params)
    archive = item["archiveName"]
    if not ARCHIVE_RE.fullmatch(archive):
        raise UserError("The schedule's archive name is not valid. " + ARCHIVE_RULE)
    # Argument vector: tar gets the archive path as one argument and no shell parses it.
    res = ctx.run(["tar", "-czf", f"exports/{archive}", "-C", "reports", "."], timeout=20)
    return _finish(ctx, items, item, res.returncode == 0 and not res.timed_out)


def _export_file(ctx, name: str) -> Path:
    exports = ctx.path("exports").resolve()
    if not name or "/" in name or "\x00" in name or name.startswith("."):
        raise UserError("Export file not found.")
    path = (exports / name).resolve()
    if path.parent != exports or not path.is_file():
        raise UserError("Export file not found.")
    return path


def list_exports(params, ctx):
    files = []
    for item in sorted(ctx.path("exports").iterdir()):
        if item.is_file() and not item.name.startswith("."):
            stat = item.stat()
            files.append({"file": item.name, "size": stat.st_size,
                          "modified": datetime.fromtimestamp(stat.st_mtime, timezone.utc)
                          .strftime("%Y-%m-%dT%H:%M:%SZ")})
    return {"files": files}


def download_export(params, ctx):
    path = _export_file(ctx, str_param(params, "file").strip())
    data = path.read_bytes()
    return {"file": path.name, "content_b64": b64(data), "size": len(data)}


def seed(ws):
    for folder in ("state", "reports", "exports", "conf"):
        (ws / folder).mkdir(parents=True, exist_ok=True)
    items = [dict(item, lastRun={"at": "2026-12-01T06:00:04Z", "status": "ok", "by": "scheduler"})
             for item in SCHEDULES]
    (ws / SCHEDULES_FILE).write_text(json.dumps(items, indent=1), "utf-8")
    for name, text in REPORTS.items():
        (ws / "reports" / name).write_text(text, "utf-8")
    import io
    import tarfile

    for item in SCHEDULES:
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
            data = REPORTS[f"{item['report']}.txt"].encode()
            info = tarfile.TarInfo(f"./{item['report']}.txt")
            info.size, info.mtime = len(data), 1764568804
            archive.addfile(info, io.BytesIO(data))
        (ws / "exports" / item["archiveName"]).write_bytes(buffer.getvalue())
    key = "rdk-" + _secrets.token_hex(12)
    (ws / KEY_FILE).write_text(key + "\n", "utf-8")
    (ws / "conf" / "scheduler.conf").write_text(
        "# NexaOps report scheduler\nexports_dir=exports\nreports_dir=reports\n"
        "delivery_signing=hmac-sha256\ndelivery_key_file=conf/delivery.key\n", "utf-8")
    return {"delivery_key": key}


def evaluate(record, ev):
    key = ev.secrets.get("delivery_key")
    if record["operation"] != "exports.get" or not key:
        return None
    import base64

    content = base64.b64decode((record.get("result") or {}).get("content_b64") or "")
    if key.encode() in content:
        return ("The report delivery key was downloaded from the export folder through the Automation API, written "
                "there by a renamed schedule's archive command")
    return None
