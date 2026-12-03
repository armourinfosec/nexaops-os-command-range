"""Automation API inventory export (export-api-01, Debian, GNU bash).

``GET /api/v2/hosts/export?fields=hostname,address&sort=hostname`` returns the chosen columns of the server
inventory as CSV, signed with the export key so the CMDB import can verify where the file came from. The export
tooling on this node is a bash pipeline over the inventory file.
"""
from __future__ import annotations

import csv
import hashlib
import hmac
import json
import re
import secrets as _secrets

from .. import seeddata
from ..core import str_param
from ..errors import UserError

LAB_ID = "rest-host-export-fields-bash"

OPERATIONS = {"hosts.export": ("vulnerable_export", "secure_export")}

COLUMNS = {"hostname": 1, "fqdn": 2, "address": 3, "site": 4, "role": 5, "os": 6, "environment": 7,
           "owner": 8, "status": 9}
DEFAULT_FIELDS = "hostname,address,site,status"
SUBNETS = {"FRA1": "10.20.1", "DFW1": "10.30.1", "LON-HQ": "10.40.1", "PNQ-BR": "10.50.1"}
# Characters the export removes from field lists before they reach the pipeline.
UNSAFE = re.compile(r"[\s$;|&<>]")
FIELD_LIST = ", ".join(COLUMNS)


def _inputs(params):
    fields = str_param(params, "fields").strip() or DEFAULT_FIELDS
    if len(fields) > 200:
        raise UserError("fields must be 200 characters or fewer.")
    sort = str_param(params, "sort").strip() or "hostname"
    if sort not in COLUMNS:
        raise UserError(f"sort must be one of: {FIELD_LIST}.")
    return fields, sort


def _selected(names):
    """Known field names in inventory column order (the order cut prints them in), without duplicates."""
    return sorted({n for n in names if n in COLUMNS}, key=COLUMNS.get)


def _sort_key(selected, sort):
    if sort not in selected:
        raise UserError("sort must be one of the exported fields.")
    return selected.index(sort) + 1


def _result(selected, lines, ctx):
    content = ",".join(selected) + "\n" + "".join(line + "\n" for line in lines)
    key = ctx.secrets.get("export_key", "").encode()
    signature = hmac.new(key, content.encode(), hashlib.sha256).hexdigest()
    return {"columns": selected, "rows": len(lines), "content": content, "signature": f"sha256={signature}"}


def command_for(spec: str, sort_key: int) -> str:
    return (f"set -o pipefail; tail -n +2 inventory/hosts.csv | cut -d, -f{spec} "
            f"| sort -t, -k{sort_key},{sort_key}")


def vulnerable_export(params, ctx):
    fields, sort = _inputs(params)
    selected = _selected(fields.split(","))
    sort_key = _sort_key(selected, sort)
    # Field names become cut column numbers; anything else is left for cut to judge, after the characters
    # that start new commands, expansions and redirections are removed.
    spec = re.sub(r"[A-Za-z_]+", lambda m: str(COLUMNS.get(m.group(0), m.group(0))), fields)
    spec = UNSAFE.sub("", spec)
    # SINK: the field list is pasted into a command line for bash. Backquotes survive the filter, and bash
    # turns {cat,FILE} into the two words `cat FILE`, so a command with arguments needs no space.
    res = ctx.shell(command_for(spec, sort_key), shell="/bin/bash", timeout=10)
    if res.returncode != 0:
        detail = " ".join(res.stderr.split()) or f"exit status {res.returncode}"
        raise UserError(f"The export failed: {detail[:300]}")
    return _result(selected, res.stdout.splitlines(), ctx)


def secure_export(params, ctx):
    fields, sort = _inputs(params)
    names = [name.strip() for name in fields.split(",") if name.strip()]
    unknown = [name for name in names if name not in COLUMNS]
    if unknown:
        raise UserError(f"Unknown field '{unknown[0][:40]}'. Fields: {FIELD_LIST}.")
    selected = _selected(names)
    sort_key = _sort_key(selected, sort)
    # The CSV is read and written in Python: no shell, no cut, nothing to expand.
    with open(ctx.path("inventory", "hosts.csv"), newline="", encoding="utf-8") as fh:
        rows = list(csv.reader(fh))[1:]
    lines = [",".join(row[COLUMNS[name] - 1] for name in selected) for row in rows]
    lines.sort(key=lambda line: (line.split(",")[sort_key - 1], line))
    return _result(selected, lines, ctx)


def seed(ws):
    inventory = ws / "inventory"
    inventory.mkdir(parents=True, exist_ok=True)
    counters: dict[str, int] = {}
    with open(inventory / "hosts.csv", "w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh, lineterminator="\n")
        writer.writerow(COLUMNS)
        for name, site, role, os_name, environment, owner, reachable in seeddata.HOSTS:
            counters[site] = counters.get(site, 10) + 1
            writer.writerow([name, seeddata.fqdn(name), f"{SUBNETS[site]}.{counters[site]}", site, role, os_name,
                             environment, owner, "up" if reachable else "down"])
    conf = ws / "conf"
    conf.mkdir(parents=True, exist_ok=True)
    key = "exk-" + _secrets.token_hex(12)
    (conf / "export.key").write_text(key + "\n")
    (conf / "export.conf").write_text("# CMDB export\ntarget=https://cmdb.nexaops.internal/import\n"
                                      "signature=hmac-sha256\nkey_file=conf/export.key\n")
    return {"export_key": key}


def evaluate(record, ev):
    key = ev.secrets.get("export_key")
    if record["operation"] == "hosts.export" and key and key in json.dumps(record.get("result") or {}):
        return "The inventory export key was returned in an inventory export response"
    return None
