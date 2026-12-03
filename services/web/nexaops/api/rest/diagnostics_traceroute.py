"""Automation API: traceroute from the core datacenter (worker: trace-api-01)."""
from __future__ import annotations

from flask import g, jsonify

from ..common import call_worker, record
from . import error, route

TRACEROUTE_SCHEMA = {
    "type": "object",
    "required": ["target"],
    "additionalProperties": False,
    "properties": {
        "target": {"type": "string", "pattern": r"^[A-Za-z0-9.-]{1,253}$", "description": "Host name or IP address"},
        "max_hops": {"type": "integer", "minimum": 1, "maximum": 15, "default": 8,
                     "description": "Maximum number of hops"},
    },
    "example": {"target": "app-01.nexaops.internal", "max_hops": 8},
}


@route("/v2/diagnostics/traceroute", ["POST"], summary="Trace the route to a host", tags=["Diagnostics"],
       description=("Traces the network path from the core datacenter probe and returns the probe's output. "
                    "Monitoring clients older than v2.3 send the same fields as a form "
                    "(`target=…&max_hops=…`) or as XML (`<traceroute><target>…</target>"
                    "<max_hops>…</max_hops></traceroute>`); both are still accepted."),
       body={"schema": TRACEROUTE_SCHEMA,
             "content_types": ("application/json", "application/x-www-form-urlencoded", "application/xml")},
       responses={"200": {"description": "Probe output"}, "400": {"description": "Invalid request"},
                  "415": {"description": "Unsupported content type"},
                  "422": {"description": "The body does not match the schema"}})
def diagnostics_traceroute():
    body = g.api_body or {}
    if body.get("target") in (None, ""):
        return error(400, "invalid_request", "target is required.")
    result = call_worker("apitrace", "api.traceroute",
                         {"target": body["target"], "max_hops": body.get("max_hops", 8)}, user=g.user)
    record("api.diagnostics.traceroute", str(body["target"])[:200])
    return jsonify(result)
