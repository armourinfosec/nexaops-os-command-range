"""Ops console GraphQL: SMTP relay probes and the relay credential check (worker: smtp-gql-01).

``probeSmtp(host)`` asks the mail gateway whether a relay's SMTP port answers: open true or false, nothing else.
Probes leave the data centre, so they are limited for every API key: at most 16 probes in one operation, at most 5
operations in a batch that contains probes, and at most 5 such requests a minute. The minute is counted from the
audit log, which every web process shares. ``verifyRelayCredential(secret)`` checks a relay credential before it
is rolled out to the other gateways.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from flask import g, request
from graphql import (FieldNode, GraphQLArgument, GraphQLBoolean, GraphQLField, GraphQLInt, GraphQLList,
                     GraphQLNonNull, GraphQLObjectType, GraphQLString, Visitor, visit)

from ...db import execute, get_db, query, transaction
from ..common import record
from . import CONSOLE, worker

MAX_PROBES = 16            # probeSmtp selections (aliases) in one operation
MAX_OPERATIONS = 5         # operations in a batch that contains probes
RATE_LIMIT = 5             # requests with probes per API key ...
RATE_WINDOW_S = 60         # ... per minute
AUDIT_ACTION = "graphql.smtp.probe"
STAMP = "%Y-%m-%d %H:%M:%S"


def _clock() -> datetime:
    return datetime.now(timezone.utc)


SmtpProbe = GraphQLObjectType("SmtpProbe", {
    "host": GraphQLField(GraphQLNonNull(GraphQLString), description="The relay that was probed."),
    "port": GraphQLField(GraphQLInt, description="The SMTP port (25)."),
    "open": GraphQLField(GraphQLNonNull(GraphQLBoolean), description="Whether the relay's SMTP port answered."),
    "checkedAt": GraphQLField(GraphQLString, description="When the probe ran (UTC)."),
    "gateway": GraphQLField(GraphQLString, description="The mail gateway that ran the probe."),
}, description="A TCP connect test from the mail gateway to a relay's SMTP port.")

MailRelay = GraphQLObjectType("MailRelay", {
    "gateway": GraphQLField(GraphQLString, description="The mail gateway."),
    "port": GraphQLField(GraphQLInt),
    "relays": GraphQLField(GraphQLList(GraphQLNonNull(GraphQLString)), description="Upstream relays, in order."),
    "credentialSource": GraphQLField(GraphQLString, description="Where the gateway keeps its relay credential."),
    "credentialFormat": GraphQLField(GraphQLString),
}, description="The mail gateway's upstream relays.")

RelayCredentialCheck = GraphQLObjectType("RelayCredentialCheck", {
    "valid": GraphQLField(GraphQLNonNull(GraphQLBoolean), description="Whether the credential is the gateway's."),
    "gateway": GraphQLField(GraphQLString),
}, description="The result of a relay credential check.")


def _probe(_root, info, host: str):
    result = worker(info, "gqlsmtp", "smtp.probe", {"host": host}, timeout=20)
    return {"host": result.get("host", host), "port": result.get("port"), "open": bool(result.get("open")),
            "checkedAt": result.get("checked_at"), "gateway": result.get("gateway")}


def _mail_relay(_root, info):
    result = worker(info, "gqlsmtp", "smtp.relay", {})
    credential = result.get("credential") or {}
    return {"gateway": result.get("gateway"), "port": result.get("port"), "relays": result.get("relays") or [],
            "credentialSource": credential.get("source"), "credentialFormat": credential.get("format")}


def _verify(_root, info, secret: str):
    result = worker(info, "gqlsmtp", "smtp.verify", {"secret": secret})
    record("graphql.smtp.verify", result.get("gateway", ""), f"valid={bool(result.get('valid'))}")
    return {"valid": bool(result.get("valid")), "gateway": result.get("gateway")}


CONSOLE.query["probeSmtp"] = GraphQLField(
    GraphQLNonNull(SmtpProbe),
    args={"host": GraphQLArgument(GraphQLNonNull(GraphQLString), description="The relay's host name or IP address.")},
    resolve=_probe,
    description=("Whether a relay's SMTP port answers, tested from the mail gateway. Limits per API key: "
                 f"{MAX_PROBES} probes in one operation, {MAX_OPERATIONS} operations in a batch, {RATE_LIMIT} "
                 "requests a minute."))

CONSOLE.query["mailRelay"] = GraphQLField(
    MailRelay, resolve=_mail_relay, description="The mail gateway's upstream relays and how it authenticates to them.")

CONSOLE.mutation["verifyRelayCredential"] = GraphQLField(
    GraphQLNonNull(RelayCredentialCheck),
    args={"secret": GraphQLArgument(GraphQLNonNull(GraphQLString), description="8 hexadecimal characters.")},
    resolve=_verify,
    description="Check a relay credential against the mail gateway's before it is rolled out to other gateways.")


# ------------------------------------------------------------------------------------------------ limits
def _count_probes(document) -> int:
    class Count(Visitor):
        def __init__(self):
            super().__init__()
            self.n = 0

        def enter_field(self, node: FieldNode, *_):
            if node.name.value == "probeSmtp":
                self.n += 1

    counter = Count()
    visit(document, counter)
    return counter.n


def probe_limits(operations: list[dict]) -> str | None:
    """Only requests that select probeSmtp: the alias cap, the batch cap, then the per-key rate."""
    counts = [_count_probes(op["document"]) for op in operations]
    if not any(counts):
        return None
    if max(counts) > MAX_PROBES:
        return f"An operation may contain at most {MAX_PROBES} SMTP probes."
    if len(operations) > MAX_OPERATIONS:
        return f"A batch that contains SMTP probes may hold at most {MAX_OPERATIONS} operations."
    actor = g.user["username"]
    now = _clock()
    since = (now - timedelta(seconds=RATE_WINDOW_S)).strftime(STAMP)
    with transaction(get_db()):
        recent = query("SELECT ts FROM audit_log WHERE actor = ? AND action = ? AND ts > ? ORDER BY ts",
                       (actor, AUDIT_ACTION, since))
        if len(recent) >= RATE_LIMIT:
            oldest = datetime.strptime(recent[0]["ts"], STAMP).replace(tzinfo=timezone.utc)
            retry = max(1, int(RATE_WINDOW_S - (now - oldest).total_seconds()) + 1)
            return (f"Rate limit exceeded: SMTP probes are limited to {RATE_LIMIT} requests a minute per API key. "
                    f"Retry in {retry} s.")
        execute("INSERT INTO audit_log (ts, actor, action, target, ip, details) VALUES (?,?,?,?,?,?)",
                (now.strftime(STAMP), actor, AUDIT_ACTION, "", request.remote_addr or "", f"{sum(counts)} probes"))
    return None


CONSOLE.policies.append(probe_limits)
