"""Automation API: fleet relays (worker: relay-gql-01).

Sites without a direct route to the core datacenter reach it through a relay. This route lists the relays, the
tasks waiting in their queues and the last flush; tasks themselves are queued and flushed by fleet tooling through
the fleet gateway's GraphQL endpoint.
"""
from __future__ import annotations

from flask import g, jsonify

from ..common import call_worker, record
from . import route


@route("/v2/fleet/relay", ["GET"], summary="List the fleet relays and their queues", tags=["Fleet"],
       description=("The relays between edge sites and the core datacenter (`relay-gql-01`): relay id, site, "
                    "upstream, the tasks waiting in the relay's queue (each one an `nxo-relay` command line) and "
                    "the output of the last flush. Tasks are queued and flushed through the fleet gateway "
                    "(GraphQL, /graphql/fleet)."),
       responses={"200": {"description": "The relays"}})
def list_fleet_relays():
    result = call_worker("gqlrelay", "relay.list", {}, user=g.user)
    record("api.fleet.relay.list")
    return jsonify(result)
