"""Ops console GraphQL: DNS lookups (dns-gql-01, Debian, /bin/sh = dash).

``Query.dnsLookup(name, type)`` resolves a name with the core datacenter resolver for the runbook tooling. The
ops console's own pages never call it; NexaOps forwards the field's arguments to this resolver node.
"""
from __future__ import annotations

from ..core import str_param
from ..errors import UserError
from ..validators import is_ip, require_host

LAB_ID = "graphql-dns-introspection"

OPERATIONS = {"gql.dns": ("vulnerable_lookup", "secure_lookup")}

RECORD_TYPES = ("A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA", "PTR", "SRV")
TYPE_RULE = f"type must be one of {', '.join(RECORD_TYPES)}."
NAME_RULE = "name must be a host name or IP address."


def _resolver() -> str:
    try:
        with open("/etc/resolv.conf") as fh:
            for line in fh:
                parts = line.split()
                if len(parts) >= 2 and parts[0] == "nameserver":
                    return parts[1]
    except OSError:
        pass
    return "unknown"


def _inputs(params):
    name = str_param(params, "name").strip()
    if not name or len(name) > 255:
        raise UserError(NAME_RULE)
    rtype = (str_param(params, "type").strip() or "A").upper()
    if rtype not in RECORD_TYPES:            # the record type is checked in both builds
        raise UserError(TYPE_RULE)
    return name, rtype


def _result(name, rtype, res, ctx):
    return {"name": name, "type": rtype, "resolver": _resolver(), "node": ctx.agent_name,
            "exit_code": res.returncode, "duration_ms": res.duration_ms,
            "answers": [line for line in res.output.splitlines() if line.strip()]}


def vulnerable_lookup(params, ctx):
    name, rtype = _inputs(params)
    # SINK: the name argument of a GraphQL field nobody in the console uses is pasted into a command line for
    # /bin/sh, so ; | & $( ) and a newline in it start new commands whose output comes back as answers.
    res = ctx.shell(f"nslookup -type={rtype} {name}", timeout=10, merge_stderr=True)
    return _result(name, rtype, res, ctx)


def secure_lookup(params, ctx):
    name, rtype = _inputs(params)
    if not (rtype == "PTR" and is_ip(name)):
        name = require_host(name, NAME_RULE)
    if name.startswith("-"):
        raise UserError(NAME_RULE)
    res = ctx.run(["nslookup", f"-type={rtype}", name], timeout=10, merge_stderr=True)   # execve(): no shell
    return _result(name, rtype, res, ctx)


def seed(ws):
    return {}


def evaluate(record, ev):
    if record["operation"] == "gql.dns" and any(e.command == "whoami" for e in ev.audit):
        return f"whoami executed on {ev.agent.name} inside the GraphQL dnsLookup field"
    return None
