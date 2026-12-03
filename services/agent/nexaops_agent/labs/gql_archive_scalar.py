"""Ops console GraphQL: log archives (archive-gql-01, Debian, /bin/sh = dash).

``Query.logArchives`` lists the compressed daily log archives and ``Query.archiveInfo(name: ArchiveName!)`` shows
one archive's sizes with ``gzip -l``. NexaOps declares ``name`` as the custom scalar ``ArchiveName`` and relies on
it to keep the value a plain archive file name, so this node uses the name as it arrives.
"""
from __future__ import annotations

import gzip
import struct
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .. import seeddata
from ..core import str_param
from ..errors import UserError

LAB_ID = "graphql-archive-scalar-variables"

OPERATIONS = {
    "archives.list": ("list_archives", "list_archives"),
    "archives.info": ("vulnerable_info", "secure_info"),
}

DAYS = 7
NOT_FOUND = "No such archive. Use logArchives for the names."


def _archives(ctx) -> dict[str, Path]:
    folder = ctx.path("archives")
    return {p.name: p for p in sorted(folder.iterdir()) if p.is_file() and p.name.endswith(".gz")}


def _name(params) -> str:
    name = str_param(params, "name").strip()
    if not name or len(name) > 200 or "\x00" in name:
        raise UserError("name is required (up to 200 characters).")
    return name


def _info(name: str, compressed: int, uncompressed: int, listing: list[str]) -> dict:
    ratio = round(100.0 * (1 - compressed / uncompressed), 1) if uncompressed else 0.0
    return {"name": name, "compressed_bytes": compressed, "uncompressed_bytes": uncompressed, "ratio": ratio,
            "listing": listing}


def vulnerable_info(params, ctx):
    name = _name(params)
    # SINK: the archive name — "guaranteed" by the ArchiveName scalar — sits between double quotes in a command
    # line for /bin/sh. The scalar only checks names written into the query, not names sent as variables, so
    # a quote, $( ) or ` ` in a variable reaches the shell.
    res = ctx.shell(f'gzip -l "archives/{name}"', timeout=10, merge_stderr=True)
    listing = [line for line in res.output.splitlines() if line.strip()]
    compressed = uncompressed = 0
    for line in listing:
        parts = line.split()
        if len(parts) >= 4 and parts[0].isdigit() and parts[1].isdigit():
            compressed, uncompressed = int(parts[0]), int(parts[1])
            break
    result = _info(name, compressed, uncompressed, listing)
    if res.returncode != 0:
        result["error"] = "gzip could not read the archive."
    return result


def secure_info(params, ctx):
    name = _name(params)
    archives = _archives(ctx)
    if name not in archives:                         # only names of real archives, checked by the node itself
        raise UserError(NOT_FOUND)
    path = archives[name]
    compressed = path.stat().st_size
    with path.open("rb") as fh:                      # read the gzip trailer natively: no program, no shell
        fh.seek(-4, 2)
        uncompressed = struct.unpack("<I", fh.read(4))[0]
    ratio = round(100.0 * (1 - compressed / uncompressed), 1) if uncompressed else 0.0
    listing = ["compressed        uncompressed  ratio uncompressed_name",
               f"{compressed:>10} {uncompressed:>19} {ratio:>5}% archives/{name[:-3]}"]
    return _info(name, compressed, uncompressed, listing)


def list_archives(params, ctx):
    return {"archives": [{"name": name, "compressed_bytes": path.stat().st_size}
                         for name, path in _archives(ctx).items()]}


def seed(ws):
    logs = ws / "logs"
    seeddata.write_logs(logs, lines=360)
    archives = ws / "archives"
    archives.mkdir(parents=True, exist_ok=True)
    last = datetime(2026, 11, 30, tzinfo=timezone.utc)
    for source in ("application", "auth", "network"):
        lines = (logs / f"{source}.log").read_text().splitlines()
        per_day = max(len(lines) // DAYS, 1)
        for day in range(DAYS):
            stamp = (last - timedelta(days=DAYS - 1 - day)).strftime("%Y-%m-%d")
            chunk = "\n".join(lines[day * per_day:(day + 1) * per_day]) + "\n"
            with gzip.GzipFile(archives / f"{source}-{stamp}.log.gz", "wb", mtime=0) as fh:
                fh.write(chunk.encode())
    return {}


def evaluate(record, ev):
    if record["operation"] == "archives.info" and any(e.command == "id" for e in ev.audit):
        return f"id executed on {ev.agent.name} inside the GraphQL archiveInfo field (an ArchiveName variable)"
    return None
