"""Runbook renderer (runbook-gql-01, Debian, /bin/sh = dash).

The ops console keeps operational runbooks. Engineers add notes to a runbook with the GraphQL mutation
``addRunbookNote``; ``renderRunbook`` later turns the runbook and its notes into the printable text the on-call
engineer gets. NexaOps screens note text for shell characters before it reaches this service, so the renderer
stores notes as sent and prints them with ``printf`` through /bin/sh.
"""
from __future__ import annotations

import json
import re
from datetime import datetime, timezone

from ..core import str_param
from ..errors import UserError

LAB_ID = "graphql-runbook-batch-second-order"

OPERATIONS = {
    "runbook.list": ("list_runbooks", "list_runbooks"),
    "runbook.note.add": ("vulnerable_add_note", "secure_add_note"),
    "runbook.render": ("vulnerable_render", "secure_render"),
}

SEED_RUNBOOKS = [
    {"id": "RB-101", "title": "Fail over db-01 to db-02", "service": "PostgreSQL", "owner": "dba-team",
     "notes": [{"text": "Check replication lag on db-02 first (under 5 s)", "author": "a.novak",
                "added_at": "2026-11-18T09:12:00Z"}]},
    {"id": "RB-102", "title": "Rotate RabbitMQ certificates", "service": "RabbitMQ", "owner": "platform-team",
     "notes": [{"text": "New chain is in the vault under mq/2026", "author": "j.okafor",
                "added_at": "2026-11-25T14:40:00Z"}]},
    {"id": "RB-103", "title": "Drain web-02 for kernel patching", "service": "Customer portal", "owner": "web-team",
     "notes": []},
]
ID_RE = re.compile(r"RB-\d{3}")
NOTE_RE = re.compile(r"[A-Za-z0-9 .,:/()#@+_%=-]{1,300}")
NOTE_MESSAGE = ("note may contain letters, digits, spaces and . , : / ( ) # @ + _ % = - only "
                "(up to 300 characters).")


def _now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# ------------------------------------------------------------------------------------------------ storage
def _store(ws):
    return ws / "runbooks" / "runbooks.json"


def _load(ctx):
    try:
        return json.loads(_store(ctx.ws).read_text("utf-8"))
    except (OSError, ValueError):
        return []


def _save(ctx, runbooks):
    path = _store(ctx.ws)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(runbooks, indent=1), "utf-8")
    tmp.replace(path)


def _find(runbooks, value):
    runbook_id = str(value or "").strip().upper()
    if ID_RE.fullmatch(runbook_id):
        for runbook in runbooks:
            if runbook["id"] == runbook_id:
                return runbook
    raise UserError("Unknown runbook.")


# ------------------------------------------------------------------------------------------------ list
def list_runbooks(params, ctx):
    return {"items": _load(ctx)}


# ------------------------------------------------------------------------------------------------ notes
def _note(params) -> str:
    note = str_param(params, "note").strip()
    if not note or len(note) > 300 or "\x00" in note:
        raise UserError("note must be 1 to 300 characters.")
    return note


def _add(params, ctx, note):
    with ctx.agent.lock:
        runbooks = _load(ctx)
        runbook = _find(runbooks, params.get("runbook_id"))
        runbook["notes"].append({"text": note, "author": ctx.user, "added_at": _now()})
        _save(ctx, runbooks)
    return runbook


def vulnerable_add_note(params, ctx):
    # NexaOps screens note text for shell characters, so the renderer stores what it receives.
    return _add(params, ctx, _note(params))


def secure_add_note(params, ctx):
    note = _note(params)
    if not NOTE_RE.fullmatch(note):
        raise UserError(NOTE_MESSAGE)
    return _add(params, ctx, note)


# ------------------------------------------------------------------------------------------------ render
def _lines(runbook) -> list[str]:
    return ([f"Runbook {runbook['id']}: {runbook['title']}", f"Service: {runbook['service']} (owner {runbook['owner']})"]
            + [f"  - {n['text']} ({n['author']}, {n['added_at']})" for n in runbook["notes"]])


def _result(runbook, lines, exit_code, ctx):
    return {"runbook_id": runbook["id"], "title": runbook["title"], "node": ctx.agent_name,
            "rendered_at": _now(), "exit_code": exit_code, "lines": lines}


def vulnerable_render(params, ctx):
    runbook = _find(_load(ctx), params.get("id"))
    # SINK (second order): notes stored by earlier requests are pasted, each in double quotes, into a printf
    # command line for /bin/sh.
    command = "printf '%s\\n' " + " ".join(f'"{line}"' for line in _lines(runbook))
    res = ctx.shell(command, timeout=10, merge_stderr=True)
    return _result(runbook, res.output.splitlines(), res.returncode, ctx)


def secure_render(params, ctx):
    runbook = _find(_load(ctx), params.get("id"))
    # Stored notes are still user input: the text is assembled in Python and never reaches a shell.
    return _result(runbook, _lines(runbook), 0, ctx)


# ------------------------------------------------------------------------------------------------ lab
def seed(ws):
    path = _store(ws)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(SEED_RUNBOOKS, indent=1), "utf-8")
    return {}


def evaluate(record, ev):
    if record["operation"] == "runbook.render" and any(e.command == "whoami" for e in ev.audit):
        return f"whoami executed on {ev.agent.name} while a runbook with a stored note was rendered"
    return None
