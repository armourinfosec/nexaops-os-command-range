"""Automation API host import (import-api-01, Debian, bash).

``POST /api/v2/inventory/imports`` takes a ZIP archive of CSV host lists (multipart/form-data). NexaOps checks the
upload itself (a plain ``.zip`` name, at most 1 MB, a ZIP signature) and hands it to this service, which checks
every entry name, unpacks the archive and identifies each entry with ``file`` before counting its rows. The reply
lists the entries, their type and row count, and the checker's output.
"""
from __future__ import annotations

import io
import json
import re
import zipfile

from ..core import b64decode_param, str_param, utcnow
from ..errors import UserError

LAB_ID = "rest-host-import-zip-entries"

OPERATIONS = {
    "imports.process": ("vulnerable_process", "secure_process"),
    "imports.list": ("list_imports", "list_imports"),
}

ARCHIVE_RE = re.compile(r"[A-Za-z0-9._-]{1,100}\.zip")
MAX_ARCHIVE = 1024 * 1024
MAX_ENTRIES = 20
MAX_ENTRY_BYTES = 256 * 1024
MAX_ENTRY_NAME = 64
# The entry-name rule of the vulnerable build: no directories or traversal, none of the characters a shell
# separates or substitutes with, and a .csv suffix.
BLOCKED_IN_ENTRY = re.compile(r"[/\\ ;&|$`<>]|\.\.")
ENTRY_RULE = ("Entry names must be plain .csv file names (no directories, spaces or ; & | $ ` < > characters, "
              "at most 64 characters).")
# The secure build: an allowlist; the name is only ever data.
SAFE_ENTRY_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,59}\.csv")
SAFE_ENTRY_RULE = ("Entry names may only contain letters, digits, dots, dashes and underscores and must end "
                   "with .csv.")


def _history(ctx) -> list:
    try:
        return json.loads(ctx.path("imports", "history.json").read_text("utf-8"))
    except (OSError, ValueError):
        return []


def _save_history(ctx, items: list) -> None:
    ctx.path("imports", "history.json").write_text(json.dumps(items[-50:], indent=1) + "\n", "utf-8")


def _open_archive(params) -> tuple[str, list[tuple[str, bytes]]]:
    name = str_param(params, "archive").strip()
    if not ARCHIVE_RE.fullmatch(name):
        raise UserError("The archive must be a .zip file with a plain name.")
    data = b64decode_param(params, "content_b64", limit=MAX_ARCHIVE)
    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
        infos = [info for info in archive.infolist() if not info.is_dir()]
    except (zipfile.BadZipFile, ValueError):
        raise UserError("The archive could not be read as a ZIP file.") from None
    if not infos:
        raise UserError("The archive contains no files.")
    if len(infos) > MAX_ENTRIES:
        raise UserError(f"An import holds at most {MAX_ENTRIES} files.")
    entries = []
    for info in infos:
        if info.file_size > MAX_ENTRY_BYTES:
            raise UserError(f"Entry '{info.filename[:64]}' is larger than 256 KB.")
        try:
            entries.append((info.filename, archive.read(info)))
        except (zipfile.BadZipFile, RuntimeError, ValueError, NotImplementedError):
            raise UserError(f"Entry '{info.filename[:64]}' could not be unpacked.") from None
    return name, entries


def _new_import(ctx) -> tuple[str, list]:
    history = _history(ctx)
    number = max([1000] + [int(item["importId"].split("-")[1]) for item in history]) + 1
    import_id = f"IMP-{number}"
    ctx.path("imports", import_id).mkdir(parents=True, exist_ok=True)
    return import_id, history


def _rows(data: bytes) -> int:
    lines = [line for line in data.decode("utf-8", "replace").splitlines() if line.strip()]
    return max(len(lines) - 1, 0)          # the first line is the CSV header


def _finish(ctx, archive, import_id, history, entries, output) -> dict:
    result = {"importId": import_id, "archive": archive, "entries": entries, "output": output,
              "importedBy": ctx.agent_name, "importedAt": utcnow()}
    history.append({"importId": import_id, "archive": archive, "entries": len(entries),
                    "rows": sum(e["rows"] for e in entries), "importedAt": result["importedAt"], "user": ctx.user})
    _save_history(ctx, history)
    return result


def vulnerable_process(params, ctx):
    archive, entries = _open_archive(params)
    for name, _ in entries:
        if BLOCKED_IN_ENTRY.search(name) or not name.endswith(".csv") or len(name) > MAX_ENTRY_NAME:
            raise UserError(f"Entry '{name[:64]}' is not allowed. {ENTRY_RULE}")
    import_id, history = _new_import(ctx)
    folder = ctx.path("imports", import_id)
    rows, output = [], []
    for name, data in entries:
        (folder / name).write_bytes(data)                  # unpacked under the entry's own name
        # SINK: the entry name sits between single quotes in a bash command line. The rule above blocks spaces
        # and ; & | $ ` < > but not a quote or a line break: a ' ends the quoting, and a newline starts a command.
        res = ctx.shell(f"file -b --mime-type 'imports/{import_id}/{name}'", shell="/bin/bash", timeout=10,
                        merge_stderr=True)
        lines = res.output.splitlines()
        output += lines
        rows.append({"name": name, "type": lines[0] if lines else "", "rows": _rows(data)})
    return _finish(ctx, archive, import_id, history, rows, output)


def secure_process(params, ctx):
    archive, entries = _open_archive(params)
    for name, _ in entries:
        if not SAFE_ENTRY_RE.fullmatch(name):
            raise UserError(f"Entry '{name[:64]}' is not allowed. {SAFE_ENTRY_RULE}")
    import_id, history = _new_import(ctx)
    folder = ctx.path("imports", import_id)
    rows, output = [], []
    for number, (name, data) in enumerate(entries, 1):
        stored = folder / f"entry-{number}.csv"          # stored under a generated name
        stored.write_bytes(data)
        # Argument vector: no shell parses anything, and the entry name never reaches the process.
        res = ctx.run(["file", "-b", "--mime-type", "--", str(stored.relative_to(ctx.ws))], timeout=10,
                      merge_stderr=True)
        lines = res.output.splitlines()
        output += lines
        rows.append({"name": name, "type": lines[0] if lines else "", "rows": _rows(data)})
    return _finish(ctx, archive, import_id, history, rows, output)


def list_imports(params, ctx):
    return {"imports": list(reversed(_history(ctx)))}


def seed(ws):
    imports = ws / "imports"
    (imports / "IMP-1001").mkdir(parents=True, exist_ok=True)
    (imports / "IMP-1001" / "fra1-hosts.csv").write_text(
        "hostname,site,role\napp-01.nexaops.internal,FRA1,application\ndb-01.nexaops.internal,FRA1,database\n")
    (imports / "IMP-1001" / "lon-hosts.csv").write_text("hostname,site,role\nedge-gw-01.nexaops.internal,LON-HQ,edge\n")
    (imports / "history.json").write_text(json.dumps([
        {"importId": "IMP-1001", "archive": "fleet-hosts-2026-11.zip", "entries": 2, "rows": 3,
         "importedAt": "2026-11-28T09:12:44Z", "user": "dana.whitfield"}], indent=1) + "\n")
    return {}


def evaluate(record, ev):
    if record["operation"] == "imports.process" and any(e.command == "whoami" for e in ev.audit):
        return (f"whoami executed on {ev.agent.name} through the name of an entry inside a host import archive "
                "uploaded to the Automation API")
    return None
