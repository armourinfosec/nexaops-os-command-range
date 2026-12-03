"""Fleet relay queue (relay-gql-01, Debian: the queue is written by bash, the relay runs it with /bin/sh = dash).

Sites without a direct route to the core datacenter reach it through a relay. Fleet tooling queues tasks on a
relay and flushes the queue to its upstream through the fleet gateway's GraphQL mutations (``/graphql/fleet``);
the Automation API lists the relays and their pending tasks (``GET /api/v2/fleet/relay``).

A task is one ``nxo-relay`` command line. Labels may use backslash escapes (``\\t``, ``\\n``, octal ``\\0NNN``) so
operators can line up the relay log: the queue decodes them with bash ``printf '%b'`` and quotes the result for the
relay's shell with bash ``printf '%q'``. The relay's shell is ``/bin/sh`` — dash, not bash.
"""
from __future__ import annotations

import json
import re
import secrets as _secrets
from datetime import datetime, timezone

from ..core import str_param
from ..errors import UserError

LAB_ID = "graphql-fleet-relay-quoting-chain"

OPERATIONS = {
    "relay.list": ("list_relays", "list_relays"),
    "relay.queue": ("queue_task", "queue_task"),
    "relay.flush": ("vulnerable_flush", "secure_flush"),
}

MAX_LABEL = 120             # characters of a label as typed
MAX_PENDING = 20            # queued tasks per relay
RELAYS_FILE = "state/relays.json"
KEY_FILE = "conf/relay-signing.key"
RELAY_ID_RE = re.compile(r"rly-[a-z0-9]{4}-[0-9a-f]{6}")
# Characters a label may not contain as typed: the relay's shell must never see a separator or an expansion.
FORBIDDEN = set(";|&$`")
LABEL_RULE = "label may not contain ; | & $ or backticks (120 characters at most)."
QUEUE_NOTE = ("Tasks are queued on a relay and flushed to its upstream through the fleet gateway "
              "(GraphQL, /graphql/fleet).")

RELAYS = [
    {"site": "AMS1", "name": "Amsterdam edge relay", "upstream": "fra1-core-relay.nexaops.internal:7443"},
    {"site": "WAW1", "name": "Warsaw edge relay", "upstream": "fra1-core-relay.nexaops.internal:7443"},
]

# nxo-relay - forward one task from this relay to its upstream, signed with the relay's key.
NXO_RELAY = r"""#!/bin/sh
# nxo-relay --relay ID --label LABEL
# Forward one queued task from this relay to its upstream, signed with the relay signing key.
relay= label=
while [ $# -gt 0 ]; do
  case "$1" in
    --relay) relay=$2; shift 2 || exit 64 ;;
    --label) label=$2; shift 2 || exit 64 ;;
    *) echo "nxo-relay: unknown argument: $1" >&2; exit 64 ;;
  esac
done
[ -n "$relay" ] && [ -n "$label" ] || { echo "nxo-relay: --relay and --label are required" >&2; exit 64; }
upstream=$(sed -n 's/^upstream=//p' conf/relay.conf)
sig=$( { cat conf/relay-signing.key; printf '%s' "$relay:$label"; } | sha256sum | cut -c1-16)
printf 'nxo-relay: %s forwarded "%s" to %s (sig %s)\n' "$relay" "$label" "$upstream" "$sig"
"""


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _load(ctx) -> list[dict]:
    return json.loads(ctx.path(RELAYS_FILE).read_text("utf-8"))


def _save(ctx, relays: list[dict]) -> None:
    ctx.path(RELAYS_FILE).write_text(json.dumps(relays, indent=1), "utf-8")


def _find(relays: list[dict], params) -> dict:
    wanted = str_param(params, "relayId").strip().lower()
    for relay in relays:
        if RELAY_ID_RE.fullmatch(wanted) and relay["relayId"] == wanted:
            return relay
    raise UserError("Unknown relay. GET /api/v2/fleet/relay lists the relays.")


def list_relays(params, ctx):
    relays = _load(ctx)
    for relay in relays:
        relay.pop("sequence", None)
        relay["pending"] = [{k: v for k, v in task.items() if k != "decoded"} for task in relay["pending"]]
    return {"relays": relays, "tasks": QUEUE_NOTE}


def _decode_and_quote(label: str, ctx) -> tuple[str, str]:
    """bash decodes the label's escapes (printf %b) and quotes the result for a shell (printf %q)."""
    res = ctx.run(["bash", "-c", 'decoded=$(printf "%b" "$1"); printf "%s\\0%q" "$decoded" "$decoded"',
                   "nxo-relay-queue", label], timeout=5)
    decoded, _, quoted = res.stdout.partition("\0")
    if res.returncode != 0 or not quoted:
        raise UserError("The label could not be read.")
    return decoded, quoted


def queue_task(params, ctx):
    relays = _load(ctx)
    relay = _find(relays, params)
    label = str_param(params, "label")
    if not label.strip() or len(label) > MAX_LABEL or FORBIDDEN & set(label) \
            or any(ord(c) < 32 or ord(c) == 127 for c in label):
        raise UserError(LABEL_RULE)
    if len(relay["pending"]) >= MAX_PENDING:
        raise UserError("The relay queue is full (20 tasks); flush it first.")
    decoded, quoted = _decode_and_quote(label, ctx)
    relay["sequence"] += 1
    task = {"taskId": f"RT-{relay['sequence']}", "relayId": relay["relayId"], "label": label,
            "command": f"nxo-relay --relay {relay['relayId']} --label {quoted}", "queuedAt": _now(),
            "queuedBy": ctx.user}
    relay["pending"].append(dict(task, decoded=decoded))
    _save(ctx, relays)
    return {**task, "queued": True}


def _flush(params, ctx, run_one) -> dict:
    relays = _load(ctx)
    relay = _find(relays, params)
    output: list[str] = []
    for task in relay["pending"]:
        res = run_one(relay, task)
        output += res.output.splitlines()
    ran = len(relay["pending"])
    relay["pending"] = []
    relay["lastFlush"] = {"ran": ran, "output": output, "flushedAt": _now(), "by": ctx.user}
    _save(ctx, relays)
    return {"relayId": relay["relayId"], "ran": ran, "output": output, "flushedAt": relay["lastFlush"]["flushedAt"]}


def vulnerable_flush(params, ctx):
    def run_one(relay, task):
        # SINK: the queued command line, quoted by bash's printf %q, is run by the relay's /bin/sh (dash). For a
        # label with a control character %q writes $'…' (ANSI-C quoting), which dash does not know: to dash it is a
        # `$` followed by an ordinary single-quoted string, so the \' inside ends the quote early.
        return ctx.shell(f"sh bin/{task['command']}", timeout=10, merge_stderr=True)

    return _flush(params, ctx, run_one)


def secure_flush(params, ctx):
    def run_one(relay, task):
        # Argument vector: the decoded label is one argument of nxo-relay; no shell ever reads it.
        return ctx.run(["sh", "bin/nxo-relay", "--relay", relay["relayId"], "--label", task["decoded"]],
                       timeout=10, merge_stderr=True)

    return _flush(params, ctx, run_one)


def seed(ws):
    for folder in ("state", "bin", "conf"):
        (ws / folder).mkdir(parents=True, exist_ok=True)
    (ws / "bin" / "nxo-relay").write_text(NXO_RELAY, "utf-8")
    relays = []
    for item in RELAYS:
        relay_id = f"rly-{item['site'].lower()}-{_secrets.token_hex(3)}"
        relays.append({"relayId": relay_id, **item, "status": "online", "sequence": 0, "pending": [],
                       "lastFlush": None})
    (ws / RELAYS_FILE).write_text(json.dumps(relays, indent=1), "utf-8")
    key = "rsk-" + _secrets.token_hex(12)
    (ws / KEY_FILE).write_text(key + "\n", "utf-8")
    (ws / "conf" / "relay.conf").write_text(
        "# NexaOps fleet relay\nupstream=fra1-core-relay.nexaops.internal:7443\nshell=/bin/sh\n"
        "signing=sha256\nsigning_key_file=conf/relay-signing.key\n", "utf-8")
    return {"relay_key": key}


def evaluate(record, ev):
    key = ev.secrets.get("relay_key")
    if record["operation"] != "relay.flush" or not key:
        return None
    if key in json.dumps(record.get("result") or {}):
        return "The relay signing key came back in a relay queue flush on relay-gql-01"
    return None
