"""Automation API file intake (files-api-01, Alpine Linux, /bin/sh = BusyBox ash).

``PUT /api/v2/files/{name}`` lets scripts drop a file into the intake inbox: the raw request body is the file
and the last path segment is its name. NexaOps forwards both to this service, which stores the file and runs
the intake checks (checksum and size) with the BusyBox tools before reporting back.
"""
from __future__ import annotations

import hashlib
import re
from datetime import datetime, timezone

from ..core import b64decode_param, str_param
from ..errors import UserError

LAB_ID = "rest-upload-path-filename"

OPERATIONS = {
    "files.ingest": ("vulnerable_ingest", "secure_ingest"),
    "files.list": ("list_inbox", "list_inbox"),
}

SHA_RE = re.compile(r"([0-9a-f]{64})\s")
SIZE_RE = re.compile(r"\s*(\d+)\s+inbox/")
# Secure build: one plain file name, no leading dot or dash.
NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,99}")
NAME_RULE = "The file name may only contain letters, digits, dots, dashes and underscores."


def _inputs(params):
    name = str_param(params, "name")
    if not name or len(name) > 200 or "/" in name or "\x00" in name or name in (".", ".."):
        raise UserError("The file name is not valid.")
    data = b64decode_param(params, "content_b64", limit=1024 * 1024)
    return name, data


def _result(name, size, sha256, lines, exit_code, ctx):
    return {"name": name, "size": size, "sha256": sha256, "checks": lines, "exit_code": exit_code,
            "intake": ctx.agent_name}


def vulnerable_ingest(params, ctx):
    name, data = _inputs(params)
    (ctx.path("inbox") / name).write_bytes(data)  # stored under the name from the URL
    # SINK: the name from the URL path sits between double quotes in a command line for BusyBox ash. A quote in
    # the name ends them; ; then starts a new command, and $( ) runs one even without the quote.
    res = ctx.shell(f'sha256sum "inbox/{name}" && wc -c "inbox/{name}"', timeout=15, merge_stderr=True)
    lines = res.output.splitlines()
    sha = next((m.group(1) for m in map(SHA_RE.match, lines) if m), None)
    size = next((int(m.group(1)) for m in map(SIZE_RE.match, lines) if m), None)
    return _result(name, size, sha, lines, res.returncode, ctx)


def secure_ingest(params, ctx):
    name, data = _inputs(params)
    if not NAME_RE.fullmatch(name):
        raise UserError(NAME_RULE)
    (ctx.path("inbox") / name).write_bytes(data)
    # The checks in Python: the name is never part of a command line.
    sha = hashlib.sha256(data).hexdigest()
    lines = [f"{sha}  inbox/{name}", f"{len(data)} inbox/{name}"]
    return _result(name, len(data), sha, lines, 0, ctx)


def list_inbox(params, ctx):
    files = []
    for item in sorted(ctx.path("inbox").iterdir()):
        if item.is_file():
            stat = item.stat()
            files.append({"name": item.name, "size": stat.st_size,
                          "modified": datetime.fromtimestamp(stat.st_mtime, timezone.utc)
                          .strftime("%Y-%m-%dT%H:%M:%SZ")})
    return {"files": files}


def seed(ws):
    inbox = ws / "inbox"
    inbox.mkdir(parents=True, exist_ok=True)
    (inbox / "agent.conf").write_text("# NexaOps agent defaults (fleet rollout 2026-11)\ninterval=60\n"
                                      "upstream=collector.nexaops.internal:8443\ntls_verify=true\n")
    (inbox / "fleet-hosts.csv").write_text("hostname,site\napp-01.nexaops.internal,FRA1\n"
                                           "db-01.nexaops.internal,FRA1\nedge-gw-01.nexaops.internal,LON-HQ\n")
    (inbox / "maintenance-2026-12.txt").write_text("Patch window: 2026-12-13 22:00-02:00 UTC (FRA1)\n")
    return {}


def evaluate(record, ev):
    if record["operation"] == "files.ingest" and any(e.command == "id" for e in ev.audit):
        return f"id executed on {ev.agent.name} through the name of a file uploaded to the Automation API"
    return None
