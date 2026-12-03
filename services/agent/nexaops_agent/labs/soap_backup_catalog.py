"""Backup catalog agent (catalog-agent-01, Alpine, /bin/sh = BusyBox ash) behind ``/soap/BackupCatalog``.

Partner backup tools read the backup catalog through the legacy integration, and operators annotate backup sets
with a short label (what is in the set, who to ask). The catalog is a text file the agent rebuilds from the sets
and their labels; until it is rebuilt — nightly, or when an administrator asks for it — it is out of date and is
not served. The catalog is signed with a key kept beside it.
"""
from __future__ import annotations

import json
import re
import secrets as _secrets
from datetime import datetime, timezone

from ..core import str_param
from ..errors import UserError

LAB_ID = "soap-backup-catalog-label-chain"

OPERATIONS = {
    "catalog.sets": ("list_sets", "list_sets"),
    "catalog.annotate": ("vulnerable_annotate", "secure_annotate"),
    "catalog.rebuild": ("vulnerable_rebuild", "secure_rebuild"),
    "catalog.get": ("get_catalog", "get_catalog"),
}

SETS_FILE = "state/sets.json"
CATALOG = "catalog.txt"
STALE = "state/catalog.stale"
MAX_LABEL = 120
LABEL_RE = re.compile(r"[A-Za-z0-9 .,:()/@+_-]{0,120}")
SET_RE = re.compile(r"BS-\d{4}")

SETS = [
    {"id": "BS-1001", "name": "operations-shares", "schedule": "daily 02:00", "retention": "30 days",
     "label": "Operations file shares (files-01)"},
    {"id": "BS-1002", "name": "databases", "schedule": "daily 01:30", "retention": "35 days",
     "label": "PostgreSQL dumps db-01 and db-02"},
    {"id": "BS-1003", "name": "network-configs", "schedule": "daily 04:00", "retention": "90 days",
     "label": "Switch and firewall configurations"},
    {"id": "BS-1004", "name": "monitoring", "schedule": "weekly Sun 03:00", "retention": "12 weeks",
     "label": "mon-01 time series and dashboards"},
]


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _sets(ctx) -> list[dict]:
    return json.loads(ctx.path(SETS_FILE).read_text("utf-8"))


def _save_sets(ctx, sets) -> None:
    ctx.path(SETS_FILE).write_text(json.dumps(sets, indent=1) + "\n", "utf-8")


def _find(params, ctx, sets) -> dict:
    set_id = str_param(params, "setId").strip().upper()
    for entry in sets:
        if entry["id"] == set_id:
            return entry
    raise UserError(f"Unknown backup set '{set_id[:16]}'. ListBackupSets returns the backup sets.")


def _header(built_at: str) -> str:
    return (f"# NexaOps backup catalog - built {built_at} by {{agent}}\n"
            "# set      label\n")


def list_sets(params, ctx):
    return {"agent": ctx.agent_name, "sets": _sets(ctx)}


def _annotate(params, ctx, check):
    sets = _sets(ctx)
    entry = _find(params, ctx, sets)
    label = str_param(params, "label").strip()
    check(label)
    entry["label"] = label
    entry["labelledBy"] = ctx.user
    entry["labelledAt"] = _now()
    _save_sets(ctx, sets)
    ctx.path(STALE).write_text(_now() + "\n")
    return {"set": entry, "catalogStale": True}


def _loose(label):
    if len(label) > MAX_LABEL:
        raise UserError(f"label is longer than {MAX_LABEL} characters.")
    if re.search(r"[;|&\r\n]", label):
        raise UserError("label may not contain ; | & or line breaks.")


def _strict(label):
    if not LABEL_RE.fullmatch(label):
        raise UserError("label may contain letters, digits, spaces and . , : ( ) / @ + _ - (up to 120 characters).")


def vulnerable_annotate(params, ctx):
    return _annotate(params, ctx, _loose)


def secure_annotate(params, ctx):
    return _annotate(params, ctx, _strict)


def _finish(ctx, built_at, warnings):
    ctx.path(STALE).unlink(missing_ok=True)
    return {"agent": ctx.agent_name, "sets": len(_sets(ctx)), "builtAt": built_at, "warnings": warnings}


def vulnerable_rebuild(params, ctx):
    built_at = _now()
    ctx.path(CATALOG).write_text(_header(built_at).replace("{agent}", ctx.agent_name), "utf-8")
    warnings = []
    for entry in _sets(ctx):
        # SINK: each set's stored label is pasted into a command line for BusyBox ash, inside double quotes:
        # $( ) and backticks still expand there.
        res = ctx.shell(f'echo "{entry["id"]}  {entry["label"]}" >> {CATALOG}', timeout=10)
        warnings += [line for line in res.stderr.splitlines() if line.strip()]
    return _finish(ctx, built_at, warnings[-5:])


def secure_rebuild(params, ctx):
    built_at = _now()
    lines = [_header(built_at).replace("{agent}", ctx.agent_name)]
    # The catalog is written by the agent itself: labels are data, never part of a command line.
    lines += [f"{entry['id']}  {entry['label']}\n" for entry in _sets(ctx)]
    ctx.path(CATALOG).write_text("".join(lines), "utf-8")
    return _finish(ctx, built_at, [])


def get_catalog(params, ctx):
    stale = ctx.path(STALE).exists()
    if stale:
        return {"agent": ctx.agent_name, "stale": True, "staleSince": ctx.path(STALE).read_text().strip()}
    text = ctx.path(CATALOG).read_text("utf-8", errors="replace")
    return {"agent": ctx.agent_name, "stale": False, "lines": [line for line in text.splitlines() if line.strip()]}


def seed(ws):
    (ws / "state").mkdir(parents=True, exist_ok=True)
    (ws / SETS_FILE).write_text(json.dumps(SETS, indent=1) + "\n")
    built_at = "2026-12-03T02:10:04Z"
    body = _header(built_at).replace("{agent}", "catalog-agent-01")
    body += "".join(f"{entry['id']}  {entry['label']}\n" for entry in SETS)
    (ws / CATALOG).write_text(body)
    conf = ws / "conf"
    conf.mkdir(parents=True, exist_ok=True)
    key = "bck-" + _secrets.token_hex(12)
    (conf / "catalog.key").write_text(key + "\n")
    (conf / "catalog.conf").write_text("# NexaOps backup catalog\ncatalog=catalog.txt\nsignature=hmac-sha256\n"
                                       "signing_key_file=conf/catalog.key\nrebuild=nightly 05:00\n")
    return {"catalog_key": key}


def evaluate(record, ev):
    key = ev.secrets.get("catalog_key")
    if record["operation"] == "catalog.get" and key and key in json.dumps(record.get("result") or {}):
        return ("The backup catalog signing key was returned by GetCatalog after a stored backup-set label "
                "was expanded by the catalog rebuild")
    return None
