"""Fleet GraphQL: the relay queue (worker: relay-gql-01).

Fleet tooling queues tasks on an edge relay (``queueRelayTask``) and flushes the queue to the relay's upstream
(``flushRelayQueue``). These are mutations of the fleet gateway (``/graphql/fleet``), which does not answer
introspection; the Automation API lists the relays (``GET /api/v2/fleet/relay``).
"""
from __future__ import annotations

from graphql import (GraphQLArgument, GraphQLBoolean, GraphQLField, GraphQLID, GraphQLInt, GraphQLList,
                     GraphQLNonNull, GraphQLObjectType, GraphQLString)

from ..common import record
from . import FLEET, worker

RelayTask = GraphQLObjectType("RelayTask", {
    "taskId": GraphQLField(GraphQLNonNull(GraphQLID), description="The task (RT-…)."),
    "relayId": GraphQLField(GraphQLNonNull(GraphQLID), description="The relay it is queued on."),
    "label": GraphQLField(GraphQLNonNull(GraphQLString), description="The label as sent."),
    "command": GraphQLField(GraphQLNonNull(GraphQLString), description="The nxo-relay command line the relay runs."),
    "queued": GraphQLField(GraphQLNonNull(GraphQLBoolean)),
    "queuedAt": GraphQLField(GraphQLString, description="UTC, ISO 8601."),
}, description="A task waiting in a relay's queue.")

RelayFlush = GraphQLObjectType("RelayFlush", {
    "relayId": GraphQLField(GraphQLNonNull(GraphQLID)),
    "ran": GraphQLField(GraphQLNonNull(GraphQLInt), description="How many queued tasks the relay ran."),
    "output": GraphQLField(GraphQLNonNull(GraphQLList(GraphQLNonNull(GraphQLString))),
                           description="The relay's output, one line per item."),
    "flushedAt": GraphQLField(GraphQLString, description="UTC, ISO 8601."),
}, description="The result of flushing a relay's queue to its upstream.")

RELAY_ID = GraphQLArgument(GraphQLNonNull(GraphQLID), description="Relay id from GET /api/v2/fleet/relay.")


def _queue(_root, info, relayId: str, label: str):  # noqa: N803 - GraphQL argument names
    result = worker(info, "gqlrelay", "relay.queue", {"relayId": relayId, "label": label})
    record("graphql.fleet.relay.queue", str(relayId), label[:120])
    return result


def _flush(_root, info, relayId: str):  # noqa: N803
    result = worker(info, "gqlrelay", "relay.flush", {"relayId": relayId}, timeout=60)
    record("graphql.fleet.relay.flush", str(relayId), f"ran={result.get('ran', 0)}")
    return result


FLEET.mutation["queueRelayTask"] = GraphQLField(
    GraphQLNonNull(RelayTask),
    args={"relayId": RELAY_ID,
          "label": GraphQLArgument(GraphQLNonNull(GraphQLString),
                                   description="Task label; backslash escapes such as \\t are decoded.")},
    resolve=_queue, description="Queue a task on an edge relay; it runs when the queue is flushed.")

FLEET.mutation["flushRelayQueue"] = GraphQLField(
    GraphQLNonNull(RelayFlush), args={"relayId": RELAY_ID}, resolve=_flush,
    description="Flush a relay's queue: the relay runs every queued task and forwards it to its upstream.")
