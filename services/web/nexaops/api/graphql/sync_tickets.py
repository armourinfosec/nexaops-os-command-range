"""Ops console GraphQL: a host's inventory sync ticket (worker: sync-agent-01).

``host(name) { syncTicket { ticket expiresAt } }`` issues the ticket the legacy InventorySync SOAP service needs for
the host. The console pages never ask for it; the monitoring agents do.
"""
from __future__ import annotations

from graphql import GraphQLField, GraphQLNonNull, GraphQLObjectType, GraphQLString

from ..common import record
from . import CONSOLE, worker

SYNC_TICKET = GraphQLObjectType("SyncTicket", lambda: {
    "ticket": GraphQLField(GraphQLNonNull(GraphQLString), description="The ticket, for example IST-5f1c0a9e2b7d4c36."),
    "host": GraphQLField(GraphQLNonNull(GraphQLString), description="The host the ticket is for."),
    "expiresAt": GraphQLField(GraphQLNonNull(GraphQLString), description="When the ticket expires (UTC, ISO 8601)."),
}, description="A ticket for one host's inventory sync (InventorySync service), valid for 15 minutes.")


def _sync_ticket(host: dict, info):
    result = worker(info, "soapsync", "sync.ticket", {"host": host["hostname"]})
    record("graphql.host.syncticket", host["hostname"], "")
    return {"ticket": result.get("ticket", ""), "host": result.get("host", host["hostname"]),
            "expiresAt": result.get("expiresAt", "")}


CONSOLE.host_fields["syncTicket"] = GraphQLField(
    SYNC_TICKET, resolve=_sync_ticket,
    description="Issues a ticket for this host's inventory sync with the monitoring agents (InventorySync service).")
