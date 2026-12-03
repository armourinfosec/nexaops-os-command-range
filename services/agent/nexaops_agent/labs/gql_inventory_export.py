"""Ops console GraphQL: inventory exports (export-gql-01, Alpine Linux, /bin/sh = BusyBox ash).

``mutation exportInventory(site, fileName)`` writes a site's server inventory as CSV into the export folder with
the BusyBox tools; ``query exportedFile(name)`` returns a file from that folder, and ``exportedFiles`` lists them.
"""
from __future__ import annotations

import os
import re
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from .. import seeddata
from ..core import str_param
from ..errors import UserError

LAB_ID = "graphql-inventory-export-mutation"

OPERATIONS = {
    "inventory.export": ("vulnerable_export", "secure_export"),
    "inventory.file": ("read_export", "read_export"),
    "inventory.files": ("list_exports", "list_exports"),
}

HEADER = "hostname,fqdn,site,role,os,environment,owner"
SUFFIX_RULE = "fileName must end in .csv."
# Secure build: one plain file name with a .csv suffix.
NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,80}\.csv")
NAME_RULE = "fileName may only contain letters, digits, dots, dashes and underscores, and end in .csv."
MAX_READ = 256 * 1024


def _site(params) -> str:
    site = str_param(params, "site").strip().upper()
    if site not in seeddata.SITES:
        raise UserError(f"site must be one of {', '.join(seeddata.SITES)}.")
    return site


def _file_name(params) -> str:
    name = str_param(params, "fileName").strip()
    if not name or len(name) > 120 or "\x00" in name:
        raise UserError("fileName is required (up to 120 characters).")
    if not name.endswith(".csv"):
        raise UserError(SUFFIX_RULE)
    return name


def _exported(site, name, path: Path):
    result = {"site": site, "fileName": name,
              "exported_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}
    if path.is_file():
        data = path.read_bytes()
        result["size"] = len(data)
        result["rows"] = max(len(data.splitlines()) - 1, 0)
    return result


def vulnerable_export(params, ctx):
    site, name = _site(params), _file_name(params)
    # SINK: fileName sits between double quotes after the > of a command line for BusyBox ash. A quote closes
    # them; ; then starts another command, and > sends its output into any file of the export folder, which
    # exportedFile returns. $( ) inside the quotes runs a command too. The suffix check only reads the end.
    command = f'(head -n 1 data/inventory.csv; grep ",{site}," data/inventory.csv) > "exports/{name}"'
    res = ctx.shell(command, timeout=15)
    if res.returncode != 0:
        raise UserError("The inventory could not be exported.")
    return _exported(site, name, ctx.path("exports") / name)


def secure_export(params, ctx):
    site, name = _site(params), _file_name(params)
    if not NAME_RE.fullmatch(name):
        raise UserError(NAME_RULE)
    # The export in Python: the file name is only a name inside the export folder, never part of a command line.
    rows = ctx.path("data", "inventory.csv").read_text().splitlines()
    lines = rows[:1] + [row for row in rows[1:] if row.split(",")[2:3] == [site]]
    exports = ctx.path("exports")
    fd, tmp = tempfile.mkstemp(dir=exports, prefix=".tmp-")
    with os.fdopen(fd, "w") as fh:
        fh.write("".join(line + "\n" for line in lines))
    os.chmod(tmp, 0o640)
    os.replace(tmp, exports / name)
    return _exported(site, name, exports / name)


def _export_file(ctx, name: str) -> Path:
    exports = ctx.path("exports").resolve()
    if not name or "/" in name or "\x00" in name or name in (".", "..") or name.startswith("."):
        raise UserError("Export file not found.")
    path = (exports / name).resolve()
    if path.parent != exports or not path.is_file():
        raise UserError("Export file not found.")
    return path


def read_export(params, ctx):
    path = _export_file(ctx, str_param(params, "name").strip())
    data = path.read_bytes()[:MAX_READ]
    return {"name": path.name, "size": path.stat().st_size, "content": data.decode("utf-8", "replace")}


def list_exports(params, ctx):
    exports = ctx.path("exports")
    files = sorted(p for p in exports.iterdir() if p.is_file() and not p.name.startswith("."))
    return {"files": [{"name": p.name, "size": p.stat().st_size,
                       "modified": datetime.fromtimestamp(p.stat().st_mtime, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}
                      for p in files]}


def _inventory_rows():
    for name, site, role, os_name, env, owner, _reachable in seeddata.HOSTS:
        yield ",".join([name, seeddata.fqdn(name), site, role.replace(",", " "), os_name, env, owner])


def seed(ws):
    data = ws / "data"
    data.mkdir(parents=True, exist_ok=True)
    rows = list(_inventory_rows())
    (data / "inventory.csv").write_text("".join(line + "\n" for line in [HEADER, *rows]))
    exports = ws / "exports"
    exports.mkdir(parents=True, exist_ok=True)
    for site in ("FRA1", "LON-HQ"):
        lines = [HEADER] + [row for row in rows if row.split(",")[2] == site]
        (exports / f"inventory-{site.lower()}-2026-11-30.csv").write_text("".join(line + "\n" for line in lines))
    return {}


UID_RE = re.compile(r"uid=\d+\(")


def evaluate(record, ev):
    if record["operation"] != "inventory.file":
        return None
    result = record.get("result") or {}
    if not UID_RE.search(result.get("content") or ""):
        return None
    # The id output must come from a command that really ran inside an exportInventory call.
    exported = ev.audit_for(ev.vulnerable_records("inventory.export"))
    if any(e.command == "id" for e in exported):
        return (f"Export file {result.get('name')} holding `id` output was returned by the GraphQL exportedFile "
                "query after an exportInventory mutation")
    return None
