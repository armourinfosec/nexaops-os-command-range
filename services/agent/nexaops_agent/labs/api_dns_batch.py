"""Automation API DNS lookups (batch-api-01, Debian, /bin/sh = dash).

``POST /api/v2/dns/lookups`` (alone or inside ``POST /api/v2/batch``) asks this worker to resolve a name, so
that pipelines can warm the resolver cache and confirm a record exists before a deployment. The caller only
learns that the lookup was accepted; the answer stays on the worker.
"""
from __future__ import annotations

import uuid

from ..audit import numeric_args
from ..core import str_param
from ..errors import UserError
from ..validators import require_choice, require_host

LAB_ID = "rest-batch-dns-blind"

OPERATIONS = {"dns.lookup": ("vulnerable_lookup", "secure_lookup")}

RECORD_TYPES = ("A", "AAAA", "MX", "TXT")
DELAY_SECONDS = 4
NAME_MESSAGE = "name must be a host name or IP address."


def _inputs(params):
    name = str_param(params, "name").strip()
    if not name or len(name) > 255:
        raise UserError(NAME_MESSAGE)
    rtype = require_choice((str_param(params, "type") or "A").upper(), RECORD_TYPES,
                           "type must be one of A, AAAA, MX, TXT.")
    return name, rtype


def _result(res):
    return {"id": "lkp_" + uuid.uuid4().hex[:12], "accepted": True, "resolved": res.returncode == 0,
            "duration_ms": res.duration_ms}


def vulnerable_lookup(params, ctx):
    name, rtype = _inputs(params)
    # SINK: the name is pasted into a command line for /bin/sh. Nothing the shell prints goes back to the
    # caller, so an injected command runs blind: only the time the request takes shows it.
    res = ctx.shell(f"nslookup -type={rtype} {name}", timeout=20)
    return _result(res)


def secure_lookup(params, ctx):
    name, rtype = _inputs(params)
    name = require_host(name, NAME_MESSAGE)
    res = ctx.run(["nslookup", f"-type={rtype}", name], timeout=20)
    return _result(res)


def seed(ws):
    return {}


def evaluate(record, ev):
    if record["operation"] != "dns.lookup" or record["elapsed_ms"] < DELAY_SECONDS * 1000:
        return None
    slept = sum(sum(numeric_args(e)) for e in ev.audit if e.command == "sleep")
    if slept >= DELAY_SECONDS:
        return f"An injected sleep delayed a queued DNS lookup by {record['elapsed_ms'] / 1000:.1f} s"
    return None
