"""Report generation and archive (report-engine-01, Debian, /bin/sh = dash).

NexaOps "Reports" asks the report engine to generate a text report. The engine
writes it into its report archive; the business application lists the archive
and lets users download files from it. The generator's output is never shown
directly - only the finished report file.
"""
from __future__ import annotations

import os
import re
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .. import reportgen, seeddata
from ..core import b64, str_param
from ..errors import UserError

LAB_ID = "redirect-report-archive"

OPERATIONS = {
    "reports.generate": ("vulnerable_generate", "secure_generate"),
    "reports.list": ("list_reports", "list_reports"),
    "reports.download": ("download_report", "download_report"),
}

DATE_RE = re.compile(r"\d{4}-\d{2}-\d{2}")
NAME_RE = re.compile(r"RPT-(\d{8})-(\d{4})\.txt")


def _inputs(params, ctx):
    rtype = str_param(params, "report_type") or "availability"
    if rtype not in reportgen.REPORT_TYPES:
        raise UserError("Unknown report type.")
    start = str_param(params, "period_from").strip()
    end = str_param(params, "period_to").strip()
    if not DATE_RE.fullmatch(start) or not DATE_RE.fullmatch(end):
        raise UserError("Enter the reporting period as YYYY-MM-DD.")
    if start > end:
        raise UserError("The period start must be before its end.")
    title = str_param(params, "title").strip() or f"{reportgen.REPORT_TYPES[rtype]} {start} to {end}"
    if len(title) > 200:
        raise UserError("Title must be 200 characters or fewer.")
    author = re.sub(r"[^A-Za-z0-9._-]", "", str_param(params, "requested_by") or ctx.user)[:40] or "nexaops"
    return rtype, start, end, title, author


def _next_filename(reports: Path) -> str:
    sequence = 0
    for item in reports.iterdir():
        match = NAME_RE.fullmatch(item.name)
        if match:
            sequence = max(sequence, int(match.group(2)))
    return f"RPT-{datetime.now(timezone.utc):%Y%m%d}-{sequence + 1:04d}.txt"


def _generated(reports: Path, filename: str):
    path = reports / filename
    if not path.is_file():
        raise UserError("The report could not be generated.")
    return {"filename": filename, "size": path.stat().st_size,
            "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}


def vulnerable_generate(params, ctx):
    rtype, start, end, title, author = _inputs(params, ctx)
    # Denylist: no $ or backticks, so command substitution "cannot" happen.
    if "$" in title or "`" in title:
        raise UserError("Title contains unsupported characters.")
    reports = ctx.path("reports")
    filename = _next_filename(reports)
    # SINK: the title sits inside single quotes in a shell command line. A quote
    # in the title closes them; ; and > are then free to run commands and to
    # redirect their output into files in the report archive.
    command = (f"cd {reports} && nxo-report --type {rtype} --from {start} --to {end} "
               f"--title '{title}' --author '{author}' > {filename}")
    res = ctx.shell(command, timeout=15)
    if res.returncode != 0:
        raise UserError("The report could not be generated.")
    return _generated(reports, filename)


def secure_generate(params, ctx):
    rtype, start, end, title, author = _inputs(params, ctx)
    title = "".join(ch for ch in title if ch.isprintable())
    reports = ctx.path("reports")
    filename = _next_filename(reports)  # chosen by the server, never by the user
    # Native library call instead of a program + shell redirection; the title is
    # only ever data. The file is written privately and moved into place
    # atomically, so readers never see a half-written report.
    text = reportgen.build_report(rtype, start, end, title, author, ctx.path("data"))
    fd, tmp = tempfile.mkstemp(dir=reports, prefix=".tmp-", suffix=".txt")
    with os.fdopen(fd, "w") as fh:
        fh.write(text)
    os.chmod(tmp, 0o640)
    os.replace(tmp, reports / filename)
    return _generated(reports, filename)


def _archive_file(ctx, name: str) -> Path:
    reports = ctx.path("reports").resolve()
    if not name or "/" in name or "\x00" in name or name in (".", ".."):
        raise UserError("Report file not found.")
    path = (reports / name).resolve()
    if path.parent != reports or not path.is_file():
        raise UserError("Report file not found.")
    return path


def list_reports(params, ctx):
    files = []
    for item in sorted(ctx.path("reports").iterdir()):
        if item.is_file() and not item.name.startswith("."):
            stat = item.stat()
            files.append({"filename": item.name, "size": stat.st_size,
                          "modified": datetime.fromtimestamp(stat.st_mtime, timezone.utc)
                          .strftime("%Y-%m-%dT%H:%M:%SZ")})
    return {"files": files}


def download_report(params, ctx):
    path = _archive_file(ctx, str_param(params, "filename").strip())
    data = path.read_bytes()
    return {"filename": path.name, "content_b64": b64(data), "size": len(data)}


def seed(ws):
    data = ws / "data"
    seeddata.write_report_data(data)
    reports = ws / "reports"
    reports.mkdir(parents=True, exist_ok=True)
    history = [
        ("20261002", "availability", "2026-09-01", "2026-09-30", "September availability review", "dana.whitfield"),
        ("20261009", "incidents", "2026-09-01", "2026-09-30", "Q3 incident summary", "priya.nair"),
        ("20261103", "availability", "2026-10-01", "2026-10-31", "October availability review", "dana.whitfield"),
        ("20261110", "capacity", "2026-10-01", "2026-11-09", "Capacity planning input - FY27", "marcus.chen"),
        ("20261117", "inventory", "2026-11-01", "2026-11-17", "Asset register reconciliation", "sam.okafor"),
        ("20261124", "incidents", "2026-11-01", "2026-11-23", "November incident review (draft)", "marcus.chen"),
    ]
    for n, (day, rtype, start, end, title, author) in enumerate(history, start=1):
        generated = datetime.strptime(day, "%Y%m%d").replace(hour=7, minute=30, tzinfo=timezone.utc)
        path = reports / f"RPT-{day}-{n:04d}.txt"
        path.write_text(reportgen.build_report(rtype, start, end, title, author, data, generated))
        stamp = (generated + timedelta(minutes=2)).timestamp()
        os.utime(path, (stamp, stamp))
    return {}


UID_RE = re.compile(rb"uid=\d+\(")


def evaluate(record, ev):
    if record["operation"] != "reports.download":
        return None
    import base64

    content = base64.b64decode((record.get("result") or {}).get("content_b64") or "")
    if not UID_RE.search(content):
        return None
    # The id output must come from a command that really ran inside a report
    # generation request - typing "uid=..." into a title does not count.
    generated = ev.audit_for(ev.vulnerable_records("reports.generate"))
    if any(e.command == "id" for e in generated):
        name = (record.get("result") or {}).get("filename")
        return f"Report archive file {name} containing `id` output was downloaded through NexaOps"
    return None
