"""Ops console GraphQL: import a host facts upload into the fleet inventory (worker: facts-gql-01).

``importFacts(uploadId)`` imports a facts file uploaded with the Automation API (``POST /api/v2/facts/uploads``):
the facts gateway pings the host named by its ``hostname=`` line and adds it to the inventory. The first importer,
``importHostFacts``, is deprecated (older provisioning scripts still call it); default introspection hides it.
"""
from __future__ import annotations

from graphql import (GraphQLArgument, GraphQLBoolean, GraphQLField, GraphQLID, GraphQLList, GraphQLNonNull,
                     GraphQLObjectType, GraphQLString)

from ..common import record
from . import CONSOLE, worker

HostFact = GraphQLObjectType("HostFact", {
    "key": GraphQLField(GraphQLNonNull(GraphQLString)),
    "value": GraphQLField(GraphQLNonNull(GraphQLString)),
}, description="One key=value line of a host facts file.")

HostFactsImport = GraphQLObjectType("HostFactsImport", {
    "uploadId": GraphQLField(GraphQLNonNull(GraphQLID), description="The facts upload (FU-…)."),
    "hostname": GraphQLField(GraphQLNonNull(GraphQLString), description="The host the facts describe."),
    "reachable": GraphQLField(GraphQLNonNull(GraphQLBoolean), description="Whether the host answered a ping."),
    "facts": GraphQLField(GraphQLNonNull(GraphQLList(GraphQLNonNull(HostFact))), description="The facts imported."),
    "output": GraphQLField(GraphQLNonNull(GraphQLList(GraphQLNonNull(GraphQLString))),
                           description="The reachability check, one line per item."),
    "importedAt": GraphQLField(GraphQLString, description="UTC, ISO 8601."),
}, description="The result of importing a host facts upload into the fleet inventory.")

UPLOAD_ARGS = {"uploadId": GraphQLArgument(GraphQLNonNull(GraphQLID),
                                           description="Upload id from POST /api/v2/facts/uploads, e.g. FU-0c41d2e7.")}


def _resolver(operation: str, action: str):
    def resolve(_root, info, uploadId: str):  # noqa: N803 - GraphQL argument name
        result = worker(info, "gqlfacts", operation, {"uploadId": uploadId}, timeout=20)
        record(action, str(uploadId), result.get("hostname", "")[:120])
        return result
    return resolve


CONSOLE.mutation["importFacts"] = GraphQLField(
    GraphQLNonNull(HostFactsImport), args=UPLOAD_ARGS, resolve=_resolver("facts.import", "graphql.facts.import"),
    description="Import a host facts upload into the fleet inventory, after checking that the host answers a ping.")

CONSOLE.mutation["importHostFacts"] = GraphQLField(
    GraphQLNonNull(HostFactsImport), args=UPLOAD_ARGS,
    resolve=_resolver("facts.import.legacy", "graphql.facts.import_legacy"),
    deprecation_reason="Use importFacts.",
    description="Import a host facts upload into the fleet inventory (the first importer, kept for old scripts).")
