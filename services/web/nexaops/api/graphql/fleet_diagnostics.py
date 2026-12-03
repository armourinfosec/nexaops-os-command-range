"""Fleet GraphQL: ``Query.agentDiagnostics`` (worker: fleet-gql-01, the fleet enrolment gateway).

Support tooling runs named health probes on the enrolment gateway through this field. It is not part of the
documented fleet API (the gateway serves ``fleetAgents``), and the fleet endpoint does not answer introspection.
"""
from __future__ import annotations

from graphql import GraphQLArgument, GraphQLField, GraphQLList, GraphQLNonNull, GraphQLString

from ..common import record
from . import FLEET, worker


def _agent_diagnostics(_root, info, probe: str):
    result = worker(info, "gqlfleet", "fleet.diagnostics", {"probe": probe})
    record("graphql.fleet.diagnostics", probe)
    return result.get("output") or []


FLEET.query["agentDiagnostics"] = GraphQLField(
    GraphQLNonNull(GraphQLList(GraphQLNonNull(GraphQLString))),
    args={"probe": GraphQLArgument(GraphQLNonNull(GraphQLString),
                                   description="Probe name: uptime, disk, memory or enrolment.")},
    resolve=_agent_diagnostics,
    description="Run a health probe on the fleet enrolment gateway; one output line per item (support tooling).")
