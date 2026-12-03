"""Automation API report exports (report-api-01, Debian, /bin/sh = dash).

``POST /api/v2/reports`` lets scripts export an operational report. The request body is a nested JSON object
(``type``, ``period.from/to``, ``output.title/format``); NexaOps forwards its fields to this service, which runs
the report engine's command-line generator and writes the export into its export folder. Scripts list the folder
(``GET /api/v2/reports/files``) and download exports from it (``GET /api/v2/reports/files/{name}``).
"""
from __future__ import annotations

import gzip
import os
import re
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .. import reportgen, seeddata
from ..core import b64, str_param
from ..errors import UserError

LAB_ID = "rest-report-nested-json"

OPERATIONS = {
    "reports.export": ("vulnerable_export", "secure_export"),
    "reports.files": ("list_exports", "list_exports"),
    "reports.download": ("download_export", "download_export"),
}

FORMATS = {"text": ".txt", "gzip": ".txt.gz"}
DATE_RE = re.compile(r"\d{4}-\d{2}-\d{2}")
EXPORT_RE = re.compile(r"EXP-(\d{8})-(\d{4})\.txt(?:\.gz)?")
# Secure build: a report title is plain words and the punctuation titles use.
TITLE_RE = re.compile(r"[A-Za-z0-9 .,:()/_+#-]{1,120}")
TITLE_RULE = "output.title may only contain letters, digits, spaces and . , : ( ) / _ + # -"


def _inputs(params, ctx):
    rtype = str_param(params, "type") or "availability"
    if rtype not in reportgen.REPORT_TYPES:
        raise UserError("type must be one of availability, incidents, capacity, inventory.")
    start = str_param(params, "period_from").strip()
    end = str_param(params, "period_to").strip()
    if not DATE_RE.fullmatch(start) or not DATE_RE.fullmatch(end):
        raise UserError("period.from and period.to must be dates (YYYY-MM-DD).")
    if start > end:
        raise UserError("period.from must not be after period.to.")
    title = str_param(params, "title").strip() or f"{reportgen.REPORT_TYPES[rtype]} {start} to {end}"
    if len(title) > 200:
        raise UserError("output.title must be 200 characters or fewer.")
    fmt = str_param(params, "format") or "text"
    if fmt not in FORMATS:
        raise UserError("output.format must be text or gzip.")
    author = re.sub(r"[^A-Za-z0-9._-]", "", ctx.user)[:40] or "automation"
    return rtype, start, end, title, fmt, author


def _next_export(exports: Path, fmt: str) -> tuple[str, str]:
    sequence = 0
    for item in exports.iterdir():
        match = EXPORT_RE.fullmatch(item.name)
        if match:
            sequence = max(sequence, int(match.group(2)))
    export_id = f"EXP-{datetime.now(timezone.utc):%Y%m%d}-{sequence + 1:04d}"
    return export_id, export_id + FORMATS[fmt]


def _exported(exports: Path, export_id: str, name: str, fmt: str):
    path = exports / name
    if not path.is_file():
        raise UserError("The report could not be exported.")
    return {"id": export_id, "file": name, "format": fmt, "size": path.stat().st_size,
            "created_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}


def vulnerable_export(params, ctx):
    rtype, start, end, title, fmt, author = _inputs(params, ctx)
    exports = ctx.path("exports")
    export_id, name = _next_export(exports, fmt)
    sink = f"> exports/{name}" if fmt == "text" else f"| gzip -c > exports/{name}"
    # SINK: output.title, taken from deep inside the JSON body, sits between double quotes in a command line for
    # /bin/sh. A quote ends them, and ;, > and $( ) then run commands and redirect their output into the export
    # folder, which the API serves.
    command = (f'nxo-report --type {rtype} --from {start} --to {end} --title "{title}" '
               f"--author {author} {sink}")
    res = ctx.shell(command, timeout=20)
    if res.returncode != 0:
        raise UserError("The report could not be exported.")
    return _exported(exports, export_id, name, fmt)


def secure_export(params, ctx):
    rtype, start, end, title, fmt, author = _inputs(params, ctx)
    if not TITLE_RE.fullmatch(title):
        raise UserError(TITLE_RULE)
    exports = ctx.path("exports")
    export_id, name = _next_export(exports, fmt)  # chosen by the service, never by the caller
    # The report engine as a library: no shell, no program, the title is only data. Written privately and moved
    # into place atomically.
    text = reportgen.build_report(rtype, start, end, title, author, ctx.path("data")).encode()
    data = gzip.compress(text) if fmt == "gzip" else text
    fd, tmp = tempfile.mkstemp(dir=exports, prefix=".tmp-")
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)
    os.chmod(tmp, 0o640)
    os.replace(tmp, exports / name)
    return _exported(exports, export_id, name, fmt)


def _export_file(ctx, name: str) -> Path:
    exports = ctx.path("exports").resolve()
    if not name or "/" in name or "\x00" in name or name in (".", "..") or name.startswith("."):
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
    data = ws / "data"
    seeddata.write_report_data(data)
    exports = ws / "exports"
    exports.mkdir(parents=True, exist_ok=True)
    history = [
        ("20261102", "availability", "2026-10-01", "2026-10-31", "October availability (CI nightly)", "ci-pipeline"),
        ("20261116", "incidents", "2026-11-01", "2026-11-15", "Incidents first half of November", "marcus.chen"),
        ("20261201", "availability", "2026-11-01", "2026-11-30", "November availability (CI nightly)", "ci-pipeline"),
    ]
    for n, (day, rtype, start, end, title, author) in enumerate(history, start=1):
        generated = datetime.strptime(day, "%Y%m%d").replace(hour=2, minute=15, tzinfo=timezone.utc)
        path = exports / f"EXP-{day}-{n:04d}.txt"
        path.write_text(reportgen.build_report(rtype, start, end, title, author, data, generated))
        stamp = (generated + timedelta(minutes=1)).timestamp()
        os.utime(path, (stamp, stamp))
    return {}


UID_RE = re.compile(rb"uid=\d+\(")


def evaluate(record, ev):
    if record["operation"] != "reports.download":
        return None
    import base64

    result = record.get("result") or {}
    content = base64.b64decode(result.get("content_b64") or "")
    if not UID_RE.search(content):
        return None
    # The id output must come from a command that really ran inside an export request: a title that merely
    # contains "uid=..." does not count.
    exported = ev.audit_for(ev.vulnerable_records("reports.export"))
    if any(e.command == "id" for e in exported):
        return f"Export file {result.get('file')} holding `id` output was downloaded through the Automation API"
    return None
