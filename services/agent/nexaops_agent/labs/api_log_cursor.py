"""Automation API log archive (logs-api-01, Debian, /bin/sh = dash).

``GET /api/v2/logs/{source}/entries`` pages through the archived daily log files of a source. NexaOps turns the
worker's position (file and line) into an opaque pagination cursor for the client and turns the cursor back
into a position on the next call. The worker signs archive bundles with a key kept beside the archive.
"""
from __future__ import annotations

import json
import random
import secrets as _secrets
from datetime import datetime, timedelta, timezone

from .. import seeddata
from ..core import int_param, str_param
from ..errors import UserError

LAB_ID = "rest-log-cursor-file"

OPERATIONS = {"logs.entries": ("vulnerable_entries", "secure_entries")}

SOURCES = seeddata.LOG_SOURCES
DAYS = ("2026-11-28", "2026-11-29", "2026-11-30")
LINES_PER_DAY = 120
BAD_CURSOR = "The cursor is not valid for this log."


def _index(ctx) -> dict[str, list[str]]:
    return json.loads(ctx.path("archive", "index.json").read_text("utf-8"))


def _inputs(params, ctx):
    source = str_param(params, "source")
    if source not in SOURCES:
        raise UserError("Unknown log source.")
    offset = int_param(params, "offset", 1, 1, 1_000_000, BAD_CURSOR)
    limit = int_param(params, "limit", 50, 1, 200, "limit must be between 1 and 200.")
    index = _index(ctx)
    name = str_param(params, "file").strip() or index[source][0]  # newest file first
    return source, name, offset, limit, index


def _page(source, name, offset, limit, entries, index):
    files = index[source]
    if len(entries) == limit:
        following = {"file": name, "offset": offset + limit}
    elif name in files and files.index(name) + 1 < len(files):
        following = {"file": files[files.index(name) + 1], "offset": 1}  # continue with the day before
    else:
        following = None
    return {"source": source, "file": name, "offset": offset, "entries": entries, "count": len(entries),
            "next": following}


def vulnerable_entries(params, ctx):
    source, name, offset, limit, index = _inputs(params, ctx)
    if "/" in name or "\x00" in name or len(name) > 200:
        raise UserError(BAD_CURSOR)
    # SINK: the file name comes from the client's cursor and is pasted between double quotes into a command
    # line for /bin/sh. A double quote ends the quoted word; $(...) and backquotes run inside it anyway.
    res = ctx.shell(f'tail -n +{offset} "archive/{name}" | head -n {limit}', timeout=10)
    entries = res.stdout.splitlines()
    if not entries and res.stderr.strip():
        raise UserError("The log archive could not be read: " + res.stderr.strip().splitlines()[0][:300])
    return _page(source, name, offset, limit, entries, index)


def secure_entries(params, ctx):
    source, name, offset, limit, index = _inputs(params, ctx)
    # The cursor may only point at a file of this source's archive index; the file is read natively.
    if name not in index[source]:
        raise UserError(BAD_CURSOR)
    lines = ctx.path("archive", name).read_text("utf-8", "replace").splitlines()
    return _page(source, name, offset, limit, lines[offset - 1:offset - 1 + limit], index)


def seed(ws):
    archive = ws / "archive"
    archive.mkdir(parents=True, exist_ok=True)
    index: dict[str, list[str]] = {}
    for source in SOURCES:
        generate = seeddata._GENERATORS[source]
        for day in DAYS:
            rng = random.Random(f"{source}-{day}")
            ts = datetime.fromisoformat(day).replace(tzinfo=timezone.utc)
            lines = []
            for _ in range(LINES_PER_DAY):
                ts += timedelta(seconds=rng.randrange(60, 700))
                lines.append(generate(rng, ts))
            (archive / f"{source}-{day}.log").write_text("\n".join(lines) + "\n")
        index[source] = [f"{source}-{day}.log" for day in reversed(DAYS)]
    (archive / "index.json").write_text(json.dumps(index, indent=1) + "\n")
    conf = ws / "conf"
    conf.mkdir(parents=True, exist_ok=True)
    key = "ask-" + _secrets.token_hex(12)
    (conf / "archive-signing.key").write_text(key + "\n")
    (conf / "archive.conf").write_text("# NexaOps log archive\nretention_days=400\nbundle_format=tar.zst\n"
                                       "signing_key_file=conf/archive-signing.key\n")
    return {"signing_key": key}


def evaluate(record, ev):
    key = ev.secrets.get("signing_key")
    if record["operation"] == "logs.entries" and key and key in json.dumps(record.get("result") or {}):
        return "The archive signing key was returned in a log entries response"
    return None
