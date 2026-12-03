"""Ops console GraphQL: TCP port checks and the maintenance switch (worker: portcheck-gql-01).

``portOpen(host, port)`` answers true or false. Port checks reach out from the core data centre, so they are
rate limited per API key: 10 requests a minute that contain port checks, at most 100 checks in one request.
``unlockMaintenance(pin)`` opens a maintenance session on the site's maintenance switch.
"""
from __future__ import annotations

import threading
import time
from collections import deque

from flask import g
from graphql import (FieldNode, GraphQLArgument, GraphQLBoolean, GraphQLField, GraphQLInt, GraphQLNonNull,
                     GraphQLObjectType, GraphQLString, Visitor, visit)

from ..common import record
from . import CONSOLE, worker

RATE_LIMIT = 10            # requests with port checks per API key ...
RATE_WINDOW_S = 60.0       # ... per minute
MAX_CHECKS = 100           # port checks in one request

_clock = time.monotonic
_lock = threading.Lock()
_recent: dict[str, deque] = {}


def _port_open(_root, info, host: str, port: int):
    result = worker(info, "gqlports", "ports.check", {"host": host, "port": port}, timeout=20)
    return bool(result.get("open"))


MaintenanceUnlock = GraphQLObjectType("MaintenanceUnlock", {
    "unlocked": GraphQLField(GraphQLNonNull(GraphQLBoolean)),
    "agent": GraphQLField(GraphQLString, description="The agent that holds the maintenance switch."),
    "sessionUntil": GraphQLField(GraphQLString, description="When the maintenance session closes (UTC)."),
    "openedBy": GraphQLField(GraphQLString),
}, description="A maintenance session on the site's maintenance switch.")


def _unlock(_root, info, pin: str):
    result = worker(info, "gqlports", "maintenance.unlock", {"pin": pin})
    record("graphql.maintenance.unlock", result.get("agent", ""), "maintenance session opened")
    return {"unlocked": bool(result.get("unlocked")), "agent": result.get("agent"),
            "sessionUntil": result.get("session_until"), "openedBy": result.get("opened_by")}


CONSOLE.query["portOpen"] = GraphQLField(
    GraphQLBoolean,
    args={"host": GraphQLArgument(GraphQLNonNull(GraphQLString), description="Host name or IP address."),
          "port": GraphQLArgument(GraphQLNonNull(GraphQLInt), description="TCP port, 1-65535.")},
    resolve=_port_open,
    description=("Whether a TCP port accepts connections, tested from the core data centre. Rate limited: "
                 f"{RATE_LIMIT} requests a minute per API key."))

CONSOLE.mutation["unlockMaintenance"] = GraphQLField(
    GraphQLNonNull(MaintenanceUnlock),
    args={"pin": GraphQLArgument(GraphQLNonNull(GraphQLString), description="The six-digit maintenance PIN.")},
    resolve=_unlock,
    description=("Open a maintenance session with the site's maintenance PIN. Five wrong PINs lock the switch "
                 "until an administrator resets it."))


# ------------------------------------------------------------------------------------------------ rate limit
def _count_port_checks(document) -> int:
    class Count(Visitor):
        def __init__(self):
            super().__init__()
            self.n = 0

        def enter_field(self, node: FieldNode, *_):
            if node.name.value == "portOpen":
                self.n += 1

    counter = Count()
    visit(document, counter)
    return counter.n


def rate_limit(operations: list[dict]) -> str | None:
    """Port checks: at most RATE_LIMIT requests per API key in RATE_WINDOW_S (one request may be a batch)."""
    checks = sum(_count_port_checks(op["document"]) for op in operations)
    if not checks:
        return None
    if checks > MAX_CHECKS:
        return f"A request may contain at most {MAX_CHECKS} port checks."
    key = g.user["username"]
    now = _clock()
    with _lock:
        recent = _recent.setdefault(key, deque())
        while recent and now - recent[0] >= RATE_WINDOW_S:
            recent.popleft()
        if len(recent) >= RATE_LIMIT:
            retry = int(RATE_WINDOW_S - (now - recent[0])) + 1
            return (f"Rate limit exceeded: port checks are limited to {RATE_LIMIT} requests a minute per API "
                    f"key. Retry in {retry} s.")
        recent.append(now)
    return None


CONSOLE.policies.append(rate_limit)
