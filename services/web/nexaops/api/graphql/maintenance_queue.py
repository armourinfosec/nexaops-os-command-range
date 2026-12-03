"""Ops console GraphQL: maintenance requests (worker: maint-gql-01).

``scheduleMaintenance(input: {...})`` queues a request built from nested input objects - the host, its window and
the notification for the host's owners. ``runMaintenanceQueue`` announces every queued request on its channel.
NexaOps checks the host against the inventory; the channel is an enum.
"""
from __future__ import annotations

from graphql import (GraphQLArgument, GraphQLEnumType, GraphQLEnumValue, GraphQLError, GraphQLField,
                     GraphQLInputField, GraphQLInputObjectType, GraphQLInt, GraphQLList, GraphQLNonNull,
                     GraphQLObjectType, GraphQLString)

from ...db import query
from ..common import record
from . import CONSOLE, worker

MaintenanceChannel = GraphQLEnumType("MaintenanceChannel", {
    "PAGER": GraphQLEnumValue("pager", description="The on-call pager."),
    "EMAIL": GraphQLEnumValue("email", description="The owning team's mailing list."),
    "CHAT": GraphQLEnumValue("chat", description="The owning team's chat channel."),
}, description="Where a maintenance announcement goes.")

MaintenanceWindowInput = GraphQLInputObjectType("MaintenanceWindowInput", {
    "start": GraphQLInputField(GraphQLNonNull(GraphQLString), description="Start, UTC (2026-12-05T22:00:00Z)."),
    "minutes": GraphQLInputField(GraphQLInt, default_value=60, description="Length in minutes, 15-480."),
})

MaintenanceNotifyInput = GraphQLInputObjectType("MaintenanceNotifyInput", {
    "channel": GraphQLInputField(GraphQLNonNull(MaintenanceChannel)),
    "message": GraphQLInputField(GraphQLNonNull(GraphQLString), description="One line for the host's owners."),
})

MaintenanceRequestInput = GraphQLInputObjectType("MaintenanceRequestInput", {
    "hostName": GraphQLInputField(GraphQLNonNull(GraphQLString), description="Host name or FQDN from the inventory."),
    "window": GraphQLInputField(GraphQLNonNull(MaintenanceWindowInput)),
    "notify": GraphQLInputField(GraphQLNonNull(MaintenanceNotifyInput)),
}, description="A maintenance request: the host, its window and who is told.")

MaintenanceRequest = GraphQLObjectType("MaintenanceRequest", {
    "id": GraphQLField(GraphQLNonNull(GraphQLInt)),
    "hostName": GraphQLField(GraphQLNonNull(GraphQLString)),
    "start": GraphQLField(GraphQLString),
    "minutes": GraphQLField(GraphQLInt),
    "channel": GraphQLField(GraphQLString),
    "message": GraphQLField(GraphQLString),
    "status": GraphQLField(GraphQLString, description="queued, sent or held."),
    "requestedBy": GraphQLField(GraphQLString),
    "requestedAt": GraphQLField(GraphQLString),
    "sentAt": GraphQLField(GraphQLString),
}, description="A queued or announced maintenance request.")

MaintenanceDelivery = GraphQLObjectType("MaintenanceDelivery", {
    "id": GraphQLField(GraphQLNonNull(GraphQLInt)),
    "hostName": GraphQLField(GraphQLString),
    "channel": GraphQLField(GraphQLString),
    "status": GraphQLField(GraphQLString, description="sent, or held when the request cannot be announced."),
    "reason": GraphQLField(GraphQLString),
    "notification": GraphQLField(GraphQLNonNull(GraphQLList(GraphQLNonNull(GraphQLString))),
                                 description="The announcement as delivered to the channel."),
})

MaintenanceQueueRun = GraphQLObjectType("MaintenanceQueueRun", {
    "processed": GraphQLField(GraphQLNonNull(GraphQLInt)),
    "agent": GraphQLField(GraphQLString),
    "deliveries": GraphQLField(GraphQLNonNull(GraphQLList(GraphQLNonNull(MaintenanceDelivery)))),
})


def _request_out(r: dict) -> dict:
    return {"id": r.get("id"), "hostName": r.get("host"), "start": r.get("start"), "minutes": r.get("minutes"),
            "channel": r.get("channel"), "message": r.get("message"), "status": r.get("status"),
            "requestedBy": r.get("requested_by"), "requestedAt": r.get("requested_at"), "sentAt": r.get("sent_at")}


def _inventory_fqdn(name: str) -> str:
    row = query("SELECT hostname, fqdn FROM hosts WHERE hostname = ? OR fqdn = ?", (name, name), one=True)
    if row is None:
        raise GraphQLError(f"Unknown host {name!r}: use a host name or FQDN from the inventory.")
    return row["fqdn"] or row["hostname"]


def _queue(_root, info):
    return [_request_out(r) for r in worker(info, "gqlmaint", "maintenance.list", {}).get("requests", [])]


def _schedule(_root, info, input: dict):  # noqa: A002 - the GraphQL argument is called input
    window, notify = input["window"], input["notify"]
    params = {"hostName": _inventory_fqdn(input["hostName"]), "start": window["start"],
              "minutes": window.get("minutes", 60), "channel": notify["channel"], "message": notify["message"]}
    queued = worker(info, "gqlmaint", "maintenance.schedule", params)
    record("graphql.maintenance.schedule", params["hostName"], f"request {queued.get('id')} at {params['start']}")
    return _request_out(queued)


def _run_queue(_root, info):
    result = worker(info, "gqlmaint", "maintenance.run", {}, timeout=60)
    record("graphql.maintenance.run", result.get("agent", ""), f"{result.get('processed', 0)} request(s)")
    return {"processed": result.get("processed", 0), "agent": result.get("agent"),
            "deliveries": [{"id": d.get("id"), "hostName": d.get("host"), "channel": d.get("channel"),
                            "status": d.get("status"), "reason": d.get("reason"),
                            "notification": d.get("notification", [])} for d in result.get("deliveries", [])]}


CONSOLE.query["maintenanceQueue"] = GraphQLField(
    GraphQLNonNull(GraphQLList(GraphQLNonNull(MaintenanceRequest))), resolve=_queue,
    description="Maintenance requests, queued and announced.")

CONSOLE.mutation["scheduleMaintenance"] = GraphQLField(
    GraphQLNonNull(MaintenanceRequest),
    args={"input": GraphQLArgument(GraphQLNonNull(MaintenanceRequestInput))},
    resolve=_schedule,
    description="Queue a maintenance request. It is announced when the queue next runs.")

CONSOLE.mutation["runMaintenanceQueue"] = GraphQLField(
    GraphQLNonNull(MaintenanceQueueRun), resolve=_run_queue,
    description="Announce every queued maintenance request on its channel.")
