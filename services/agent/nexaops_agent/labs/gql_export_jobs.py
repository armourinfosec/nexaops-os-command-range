"""Ops console export jobs (exportjobs-gql-01, Alpine Linux, /bin/sh = BusyBox ash).

Administrators export the access audit trail for auditors and the SIEM: ``mutation createExportJob(input: {format,
fileName})`` runs the export tool and writes its output into the export folder; ``query exportJobs`` lists the
jobs. Only a job id and a status come back — the files are downloaded from the Automation API
(``GET /api/v2/exports/{file}``). Every export is signed with the key kept in ``conf/``.
"""
from __future__ import annotations

import json
import os
import re
import secrets as _secrets
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from ..core import str_param
from ..errors import UserError

LAB_ID = "graphql-admin-export-redirect-chain"

OPERATIONS = {
    "exports.jobs": ("list_jobs", "list_jobs"),
    "exports.create": ("vulnerable_create", "secure_create"),
    "exports.files": ("list_files", "list_files"),
    "exports.fetch": ("fetch_file", "fetch_file"),
}

FORMATS = ("csv", "json")
JOBS_FILE = "state/jobs.json"
EXPORT_TOOL = "scripts/nxo-export.sh"
MAX_NAME = 80
MAX_JOBS = 40
MAX_READ = 256 * 1024
# Secure build: one plain file name in the export folder, with the format's suffix.
NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,75}\.(csv|json)")
NAME_RULE = ("fileName may only contain letters, digits, dots, dashes and underscores, and end in .csv or .json "
             f"(up to {MAX_NAME} characters).")

NXO_EXPORT = r"""#!/bin/sh
# nxo-export FORMAT - print the access audit trail (data/audit-events.csv, the last 30 days) as csv or json.
# Export jobs write its output into exports/; the export service signs each file with conf/export-signing.key.
fmt="$1"
src=data/audit-events.csv
[ -f "$src" ] || { echo "nxo-export: $src: no such file" >&2; exit 66; }
case "$fmt" in
  csv) cat "$src" ;;
  json) awk -F, 'NR == 1 { n = split($0, h, ","); printf "["; next }
                 { printf "%s{", (NR > 2 ? "," : "")
                   for (i = 1; i <= n; i++) printf "%s\"%s\":\"%s\"", (i > 1 ? "," : ""), h[i], $i
                   printf "}" }
                 END { print "]" }' "$src" ;;
  *) echo "nxo-export: unknown format '$fmt'" >&2; exit 64 ;;
esac
"""

AUDIT_EVENTS = [
    "timestamp,user,action,target,source_ip",
    "2026-11-03T08:12:44Z,marcus.chen,login,nexaops,10.20.4.31",
    "2026-11-03T08:15:02Z,marcus.chen,diagnostics.run,app-01,10.20.4.31",
    "2026-11-05T14:40:19Z,dana.whitfield,user.role.change,priya.nair,10.20.4.12",
    "2026-11-08T22:03:51Z,svc-backup,backup.run,operations-shares,10.30.1.8",
    "2026-11-12T09:27:33Z,priya.nair,document.upload,Operations/runbook-db.md,10.20.4.44",
    "2026-11-17T11:58:06Z,dana.whitfield,apikey.rotate,marcus.chen,10.20.4.12",
    "2026-11-21T07:45:10Z,marcus.chen,maintenance.run,nginx,10.20.4.31",
    "2026-11-26T16:20:57Z,tom.becker,login.failed,nexaops,10.20.6.77",
    "2026-11-29T10:02:14Z,dana.whitfield,export.create,audit-2026-11.csv,10.20.4.12",
]

JOBS = [
    {"id": "EXJ-3101", "format": "csv", "fileName": "audit-2026-10.csv", "status": "completed",
     "createdBy": "dana.whitfield", "createdAt": "2026-11-01T06:00:12Z"},
    {"id": "EXJ-3102", "format": "json", "fileName": "audit-2026-10-siem.json", "status": "completed",
     "createdBy": "dana.whitfield", "createdAt": "2026-11-01T06:00:40Z"},
    {"id": "EXJ-3103", "format": "csv", "fileName": "audit-2026-11.csv", "status": "completed",
     "createdBy": "dana.whitfield", "createdAt": "2026-11-29T10:02:14Z"},
]


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _jobs(ctx) -> list[dict]:
    return json.loads(ctx.path(JOBS_FILE).read_text("utf-8"))


def _save_jobs(ctx, jobs) -> None:
    ctx.path(JOBS_FILE).write_text(json.dumps(jobs[-MAX_JOBS:], indent=1) + "\n", "utf-8")


def _format(params) -> str:
    fmt = str_param(params, "format").strip().lower()
    if fmt not in FORMATS:
        raise UserError("format must be csv or json.")
    return fmt


def _file_name(params, fmt: str) -> str:
    name = str_param(params, "fileName").strip()
    if not name or len(name) > MAX_NAME:
        raise UserError(f"fileName is required (up to {MAX_NAME} characters).")
    if any(ch in name for ch in "\x00\r\n"):
        raise UserError("fileName must be a single line.")
    if name.startswith("/") or ".." in name:
        raise UserError("fileName is a name inside the export folder, not a path.")
    if not name.endswith(f".{fmt}"):
        raise UserError(f"fileName must end in .{fmt} for a {fmt} export.")
    return name


def _record_job(ctx, fmt, name, ok: bool) -> dict:
    jobs = _jobs(ctx)
    number = max([int(job["id"].split("-")[1]) for job in jobs] + [3100]) + 1
    job = {"id": f"EXJ-{number}", "format": fmt, "fileName": name, "status": "completed" if ok else "failed",
           "createdBy": ctx.user, "createdAt": _now()}
    jobs.append(job)
    _save_jobs(ctx, jobs)
    return {"id": job["id"], "status": job["status"]}


def list_jobs(params, ctx):
    return {"agent": ctx.agent_name, "jobs": _jobs(ctx)}


def vulnerable_create(params, ctx):
    fmt = _format(params)
    name = _file_name(params, fmt)
    # SINK: fileName is pasted after the > of a command line for BusyBox ash. A ; ends the export and starts
    # another command, whose own > writes any output into the export folder that the Automation API serves.
    # The checks only look at the suffix, a leading / and ..; nothing comes back but a job id and a status.
    res = ctx.shell(f"sh {EXPORT_TOOL} {fmt} > exports/{name}", timeout=15)
    return _record_job(ctx, fmt, name, res.returncode == 0)


def secure_create(params, ctx):
    fmt = _format(params)
    name = _file_name(params, fmt)
    if not NAME_RE.fullmatch(name):
        raise UserError(NAME_RULE)
    # The export tool runs from an argument vector; the agent writes its output into the folder itself, so the
    # file name is only a name, never part of a command line.
    res = ctx.run(["sh", EXPORT_TOOL, fmt], timeout=15)
    if res.returncode == 0:
        exports = ctx.path("exports")
        fd, tmp = tempfile.mkstemp(dir=exports, prefix=".tmp-")
        with os.fdopen(fd, "wb") as fh:
            fh.write(res.stdout.encode())
        os.chmod(tmp, 0o640)
        os.replace(tmp, exports / name)
    return _record_job(ctx, fmt, name, res.returncode == 0)


def _export_file(ctx, name: str) -> Path:
    exports = ctx.path("exports").resolve()
    if not name or "/" in name or "\x00" in name or name.startswith("."):
        raise UserError("Export file not found.")
    path = (exports / name).resolve()
    if path.parent != exports or not path.is_file():
        raise UserError("Export file not found.")
    return path


def list_files(params, ctx):
    exports = ctx.path("exports")
    files = sorted(p for p in exports.iterdir() if p.is_file() and not p.name.startswith("."))
    return {"files": [{"name": p.name, "size": p.stat().st_size,
                       "modified": datetime.fromtimestamp(p.stat().st_mtime, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}
                      for p in files]}


def fetch_file(params, ctx):
    path = _export_file(ctx, str_param(params, "name").strip())
    data = path.read_bytes()[:MAX_READ]
    return {"name": path.name, "size": path.stat().st_size, "content": data.decode("utf-8", "replace")}


def seed(ws):
    for folder in ("state", "data", "scripts", "exports", "conf"):
        (ws / folder).mkdir(parents=True, exist_ok=True)
    (ws / "data" / "audit-events.csv").write_text("".join(line + "\n" for line in AUDIT_EVENTS))
    (ws / EXPORT_TOOL).write_text(NXO_EXPORT)
    (ws / JOBS_FILE).write_text(json.dumps(JOBS, indent=1) + "\n")
    header, rows = AUDIT_EVENTS[0], AUDIT_EVENTS[1:]
    (ws / "exports" / "audit-2026-10.csv").write_text(header + "\n" + "".join(r + "\n" for r in rows[:4]))
    (ws / "exports" / "audit-2026-10-siem.json").write_text(json.dumps(
        [dict(zip(header.split(","), r.split(","))) for r in rows[:4]], separators=(",", ":")) + "\n")
    (ws / "exports" / "audit-2026-11.csv").write_text("".join(line + "\n" for line in AUDIT_EVENTS))
    key = "exs-" + _secrets.token_hex(12)
    (ws / "conf" / "export-signing.key").write_text(key + "\n")
    (ws / "conf" / "export.conf").write_text("# NexaOps export service\nsource=data/audit-events.csv\n"
                                             "folder=exports\nsignature=hmac-sha256\n"
                                             "signing_key_file=conf/export-signing.key\nretention=90d\n")
    return {"export_key": key}


def evaluate(record, ev):
    key = ev.secrets.get("export_key")
    if record["operation"] != "exports.fetch" or not key:
        return None
    if key in ((record.get("result") or {}).get("content") or ""):
        return ("The export signing key was downloaded from the export folder after an administrator's export "
                "job file name ran a second command")
    return None
