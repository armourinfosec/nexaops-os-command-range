"""Monitoring agent inventory sync (sync-agent-01, Debian, no shell: `grep` with an argument vector).

The legacy InventorySync SOAP service tells the monitoring agents whether a host's package and service inventory
still matches what they expect: ``SyncInventory`` looks for the caller's filters in the host's inventory file and
answers only true or false. A sync needs a ticket for the host, issued by the ops console (GraphQL
``host(name) { syncTicket }``). ``ConfirmSync`` closes a sync with the agent's sync signature, which is kept in the
agent's signing key file and never returned.
"""
from __future__ import annotations

import hmac
import json
import re
import secrets as _secrets
import time
from datetime import datetime, timezone

from ..core import str_param, utcnow
from ..errors import UserError

LAB_ID = "soap-inventory-sync-grep-chain"

OPERATIONS = {
    "sync.ticket": ("issue_ticket", "issue_ticket"),
    "sync.run": ("vulnerable_sync", "secure_sync"),
    "sync.confirm": ("confirm_sync", "confirm_sync"),
}

KEY_FILE = "conf/sync-signing.key"
TICKET_TTL_S = 900
MAX_FILTERS = 8
MAX_FILTER = 128
TICKET_MESSAGE = "A valid sync ticket is required; the ops console issues sync tickets per host."
FILTER_RE = re.compile(r"[A-Za-z0-9._-]{1,64}")
FILTER_RULE = "Filters may only contain letters, digits, dots, dashes and underscores (at most 64 characters)."

INVENTORY = {
    "app-01": [("package", "openjdk-17-jre", "17.0.13+11-2"), ("package", "nginx", "1.24.0-1"),
               ("service", "nexaops-app", "running"), ("service", "nginx", "running")],
    "app-02": [("package", "openjdk-17-jre", "17.0.13+11-2"), ("service", "nexaops-app", "running")],
    "web-01": [("package", "nginx", "1.24.0-1"), ("package", "openssl", "3.0.15-1"),
               ("service", "nginx", "running"), ("service", "node-exporter", "running")],
    "web-02": [("package", "nginx", "1.24.0-1"), ("package", "openssl", "3.0.15-1"), ("service", "nginx", "stopped")],
    "db-01": [("package", "postgresql-15", "15.10-0+deb12u1"), ("package", "openssl", "3.0.15-1"),
              ("service", "postgresql", "running"), ("service", "node-exporter", "running")],
    "db-02": [("package", "postgresql-15", "15.10-0+deb12u1"), ("service", "postgresql", "running")],
    "cache-01": [("package", "redis-server", "7.0.15-1"), ("service", "redis-server", "running")],
    "mq-01": [("package", "rabbitmq-server", "3.10.8-1"), ("service", "rabbitmq-server", "running")],
    "mon-01": [("package", "prometheus", "2.42.0+ds-5"), ("service", "prometheus", "running")],
    "backup-01": [("package", "restic", "0.14.0-1"), ("service", "restic-backup.timer", "active")],
}


def _iso(epoch: float) -> str:
    return datetime.fromtimestamp(epoch, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _tickets(ctx) -> dict:
    try:
        tickets = json.loads(ctx.path("state", "tickets.json").read_text("utf-8"))
    except (OSError, ValueError):
        tickets = {}
    return {t: v for t, v in tickets.items() if v["expires"] > time.time()}


def _host(params) -> str:
    host = str_param(params, "host").strip().lower()
    if host not in INVENTORY:
        raise UserError(f"sync-agent-01 keeps no inventory for '{host[:64]}'.")
    return host


def issue_ticket(params, ctx):
    host = _host(params)
    tickets = _tickets(ctx)
    ticket = "IST-" + _secrets.token_hex(8)
    tickets[ticket] = {"host": host, "expires": time.time() + TICKET_TTL_S, "user": ctx.user}
    ctx.path("state", "tickets.json").write_text(json.dumps(tickets, indent=1) + "\n", "utf-8")
    return {"ticket": ticket, "host": host, "expiresAt": _iso(tickets[ticket]["expires"])}


def _ticket_host(params, ctx) -> str:
    entry = _tickets(ctx).get(str_param(params, "ticket").strip())
    if not entry:
        raise UserError(TICKET_MESSAGE)
    return entry["host"]


def _filters(params) -> list[str]:
    filters = params.get("filters")
    if not isinstance(filters, list) or not filters or not all(isinstance(f, str) and f for f in filters):
        raise UserError("Send at least one filter.")
    if len(filters) > MAX_FILTERS or any(len(f) > MAX_FILTER for f in filters):
        raise UserError(f"At most {MAX_FILTERS} filters of up to {MAX_FILTER} characters.")
    return filters


def _answer(ctx, host: str, filters: list[str], res) -> dict:
    in_sync = res.returncode == 0 and not res.timed_out
    history = json.loads(ctx.path("state", "syncs.json").read_text("utf-8"))
    history.append({"host": host, "filters": len(filters), "inSync": in_sync, "at": utcnow(), "user": ctx.user})
    ctx.path("state", "syncs.json").write_text(json.dumps(history[-200:], indent=1) + "\n", "utf-8")
    return {"host": host, "inSync": in_sync}


def vulnerable_sync(params, ctx):
    host = _ticket_host(params, ctx)
    filters = _filters(params)
    # The check: no filter may climb out of the workspace or name an absolute path.
    for value in filters:
        if ".." in value or value.startswith("/"):
            raise UserError("Filters may not contain '..' or start with '/'.")
    # SINK: the filters become arguments of grep in front of the inventory file, with no -e and no `--`: a filter
    # that starts with a dash is an option, and any filter after the first pattern is one more file to search.
    # Only the exit status comes back (true when grep selected a line in any of the files it read).
    res = ctx.run(["grep", "-c", *filters, f"inventory/{host}.csv"], timeout=10)
    return _answer(ctx, host, filters, res)


def secure_sync(params, ctx):
    host = _ticket_host(params, ctx)
    filters = _filters(params)
    if not all(FILTER_RE.fullmatch(value) for value in filters):
        raise UserError(FILTER_RULE)
    # Every filter is a pattern (-e), and `--` ends the options before the one file grep may read.
    argv = ["grep", "-c"]
    for value in filters:
        argv += ["-e", value]
    res = ctx.run([*argv, "--", f"inventory/{host}.csv"], timeout=10)
    return _answer(ctx, host, filters, res)


def confirm_sync(params, ctx):
    host = _ticket_host(params, ctx)
    signature = str_param(params, "signature").strip().lower()
    key = ctx.path(*KEY_FILE.split("/")).read_text("utf-8").strip()
    confirmed = bool(signature) and hmac.compare_digest(signature.encode(), key.encode())
    return {"host": host, "confirmed": confirmed, "keyFile": KEY_FILE}


def seed(ws):
    for folder in ("inventory", "conf", "state"):
        (ws / folder).mkdir(parents=True, exist_ok=True)
    for host, rows in INVENTORY.items():
        (ws / "inventory" / f"{host}.csv").write_text(
            "kind,name,state\n" + "".join(f"{kind},{name},{state}\n" for kind, name, state in rows))
    key = _secrets.token_hex(6)
    (ws / KEY_FILE).write_text(key + "\n")
    (ws / "conf" / "sync.conf").write_text(
        "# NexaOps inventory sync\ninventory_dir=inventory\nmatcher=grep -c\n"
        f"signing_key_file={KEY_FILE}\nticket_ttl={TICKET_TTL_S}\n")
    (ws / "state" / "tickets.json").write_text("{}\n")
    (ws / "state" / "syncs.json").write_text("[]\n")
    return {"sync_key": key}


def evaluate(record, ev):
    result = record.get("result") or {}
    if record["operation"] == "sync.confirm" and record["status"] == "ok" and result.get("confirmed") is True:
        return (f"the sync signing key of {ev.agent.name}, never returned by NexaOps, was read one true/false sync "
                "answer at a time and confirmed")
    return None
