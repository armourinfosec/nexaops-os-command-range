"""Automation API: ping a host from the core datacenter (worker: api-probe-01)."""
from __future__ import annotations

from flask import g, jsonify, request

from ..common import call_worker, record
from . import path_param, query_param, route


@route("/v2/diagnostics/ping/<target>", ["GET"], summary="Ping a host from the core datacenter",
       tags=["Diagnostics"],
       description="Sends ICMP echo requests from the core datacenter probe and returns the probe's output.",
       parameters=[path_param("target", "Host name or IP address", "app-01.nexaops.internal"),
                   query_param("count", "Echo requests to send (1-5)", {"type": "integer", "minimum": 1,
                                                                        "maximum": 5, "default": 2})],
       responses={"200": {"description": "Probe output"}, "400": {"description": "Invalid target"}})
def ping(target: str):
    result = call_worker("apiping", "api.ping", {"target": target, "count": request.args.get("count", "2")},
                         user=g.user)
    record("api.diagnostics.ping", target)
    return jsonify(result)
