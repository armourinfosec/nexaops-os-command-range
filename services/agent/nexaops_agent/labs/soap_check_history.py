"""Monitoring-agent SOAP service: check history exports (history-agent-01, Alpine Linux, /bin/sh = BusyBox ash).

``POST /soap/CheckHistory`` dispatches on the ``SOAPAction`` header, as the older agents' toolkit did.
``ExportHistory(hostName, fileName)`` writes a host's availability-check history into the export folder with the
BusyBox tools; ``GetExport(fileName)`` returns a file from that folder.
"""
from __future__ import annotations

import os
import random
import re
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .. import seeddata
from ..core import b64, str_param
from ..errors import UserError

LAB_ID = "soap-history-export-soapaction"

OPERATIONS = {
    "history.export": ("vulnerable_export", "secure_export"),
    "history.download": ("download_export", "download_export"),
}

SUFFIXES = (".txt", ".csv")
SUFFIX_RULE = "fileName must end in .txt or .csv."
# Secure build: one plain file name with a .txt or .csv suffix.
NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,80}\.(?:txt|csv)")
NAME_RULE = "fileName may only contain letters, digits, dots, dashes and underscores, and end in .txt or .csv."
HOSTS = [seeddata.fqdn(h[0]) for h in seeddata.HOSTS]
FORMAT = "%s  %-6s %5s ms"


def _host(params) -> str:
    host = str_param(params, "hostName").strip().lower()
    if host and "." not in host:
        host = seeddata.fqdn(host)
    if host not in HOSTS:
        raise UserError("hostName is not a monitored host.")
    return host


def _file_name(params) -> str:
    name = str_param(params, "fileName").strip()
    if not name or len(name) > 120 or "\x00" in name:
        raise UserError("fileName is required (up to 120 characters).")
    if not name.endswith(SUFFIXES):
        raise UserError(SUFFIX_RULE)
    return name


def _exported(host, name, path: Path):
    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    result = {"hostName": host, "fileName": name, "exportedAt": stamp}
    if path.is_file():
        result["size"] = path.stat().st_size
        result["entries"] = len(path.read_bytes().splitlines())
    return result


def vulnerable_export(params, ctx):
    host, name = _host(params), _file_name(params)
    # SINK: fileName sits between double quotes after the > of a command line for BusyBox ash. A quote ends them;
    # ; then starts another command, and >> sends its output into any file of the export folder, which GetExport
    # serves. The suffix check only looks at the end of the string.
    command = (f'grep "^{host}," data/history.csv | awk -F, \'{{ printf "{FORMAT}\\n", $2, $3, $4 }}\' '
               f'> "exports/{name}"')
    res = ctx.shell(command, timeout=15)
    if res.returncode != 0:
        raise UserError("The history could not be exported.")
    return _exported(host, name, ctx.path("exports") / name)


def secure_export(params, ctx):
    host, name = _host(params), _file_name(params)
    if not NAME_RE.fullmatch(name):
        raise UserError(NAME_RULE)
    # The export in Python: the file name is only a name inside the export folder, never part of a command line.
    lines = []
    for row in ctx.path("data", "history.csv").read_text().splitlines():
        fields = row.split(",")
        if len(fields) == 4 and fields[0] == host:
            lines.append(FORMAT % (fields[1], fields[2], fields[3]))
    exports = ctx.path("exports")
    fd, tmp = tempfile.mkstemp(dir=exports, prefix=".tmp-")
    with os.fdopen(fd, "w") as fh:
        fh.write("".join(line + "\n" for line in lines))
    os.chmod(tmp, 0o640)
    os.replace(tmp, exports / name)
    return _exported(host, name, exports / name)


def _export_file(ctx, name: str) -> Path:
    exports = ctx.path("exports").resolve()
    if not name or "/" in name or "\x00" in name or name in (".", "..") or name.startswith("."):
        raise UserError("Export file not found.")
    path = (exports / name).resolve()
    if path.parent != exports or not path.is_file():
        raise UserError("Export file not found.")
    return path


def download_export(params, ctx):
    path = _export_file(ctx, str_param(params, "fileName").strip())
    data = path.read_bytes()
    return {"fileName": path.name, "size": len(data), "content_b64": b64(data)}


def _history_rows():
    rng = random.Random(2611)
    start = datetime(2026, 11, 24, tzinfo=timezone.utc)
    for name, *_rest, reachable in seeddata.HOSTS:
        for step in range(28):                      # every 6 hours for a week
            at = start + timedelta(hours=6 * step, minutes=rng.randint(0, 4))
            if not reachable:
                status, latency = "down", "-"
            else:
                status = "warn" if rng.random() < 0.06 else "ok"
                latency = str(rng.randint(1, 9) if status == "ok" else rng.randint(180, 900))
            yield f"{seeddata.fqdn(name)},{at:%Y-%m-%dT%H:%M:%SZ},{status},{latency}"


def seed(ws):
    data = ws / "data"
    data.mkdir(parents=True, exist_ok=True)
    rows = list(_history_rows())
    (data / "history.csv").write_text("".join(row + "\n" for row in rows))
    exports = ws / "exports"
    exports.mkdir(parents=True, exist_ok=True)
    for host, name in (("db-01", "db-01-weekly.txt"), ("web-01", "web-01-weekly.txt")):
        fqdn = seeddata.fqdn(host)
        lines = [FORMAT % tuple(r.split(",")[1:]) for r in rows if r.startswith(fqdn + ",")]
        (exports / name).write_text("".join(line + "\n" for line in lines))
    return {}


UID_RE = re.compile(rb"uid=\d+\(")


def evaluate(record, ev):
    if record["operation"] != "history.download":
        return None
    import base64

    result = record.get("result") or {}
    content = base64.b64decode(result.get("content_b64") or "")
    if not UID_RE.search(content):
        return None
    # The id output must come from a command that really ran inside an ExportHistory call.
    exported = ev.audit_for(ev.vulnerable_records("history.export"))
    if any(e.command == "id" for e in exported):
        return (f"Export file {result.get('fileName')} holding `id` output was returned by GetExport on the "
                "CheckHistory SOAP service")
    return None
