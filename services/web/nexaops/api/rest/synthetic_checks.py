"""Automation API: synthetic TCP checks (worker: synthetic-check-01)."""
from __future__ import annotations

from flask import g, jsonify

from ..common import call_worker, record
from . import ApiError, route

CHECK_SCHEMA = {
    "type": "object",
    "additionalProperties": False,
    "properties": {
        "name": {"type": "string", "minLength": 1, "maxLength": 80},
        "host": {"type": "string", "pattern": "^[A-Za-z0-9.-]{1,253}$",
                 "description": "Host name or IP address to connect to"},
        "port": {"type": "integer", "minimum": 1, "maximum": 65535},
        "enabled": {"type": "boolean"},
    },
}
CHECK_ID = {"name": "id", "in": "path", "required": True, "description": "Check id (see GET /v2/checks)",
            "schema": {"type": "integer"}, "example": 101}


def _checks():
    return call_worker("apichecks", "checks.list", {}, user=g.user)["items"]


@route("/v2/checks", ["GET"], summary="List synthetic checks", tags=["Monitoring"],
       description="The TCP checks the synthetic check runner can run on demand.")
def list_synthetic_checks():
    items = _checks()
    return jsonify({"items": items, "count": len(items)})


@route("/v2/checks/<int:id>", ["GET"], summary="Get a synthetic check", tags=["Monitoring"],
       parameters=[CHECK_ID], responses={"200": {"description": "The check"}, "404": {"description": "Unknown check"}})
def get_synthetic_check(id: int):
    for check in _checks():
        if check["id"] == id:
            return jsonify(check)
    raise ApiError(404, "not_found", "Unknown check.")


@route("/v2/checks/<int:id>", ["PATCH"], summary="Change a synthetic check", tags=["Monitoring"],
       description=("Changes the name, host, port or state of a check. Send only the fields to change. Clients "
                    "behind proxies that only pass GET and POST can send this request as `POST` with the header "
                    "`X-HTTP-Method-Override: PATCH`."),
       parameters=[CHECK_ID], body={"schema": CHECK_SCHEMA, "content_types": ("application/json",)},
       responses={"200": {"description": "The stored check"}, "422": {"description": "Invalid body"}})
def update_synthetic_check(id: int):
    changes = {k: v for k, v in (g.api_body or {}).items() if k in CHECK_SCHEMA["properties"]}
    check = call_worker("apichecks", "checks.update", {"id": id, **changes}, user=g.user)
    record("api.checks.update", str(id), ", ".join(f"{k}={v}" for k, v in changes.items()))
    return jsonify(check)


@route("/v2/checks/<int:id>/run", ["POST"], summary="Run a synthetic check now", tags=["Monitoring"],
       description="Connects to the check's host and port from the synthetic check runner and returns the result.",
       parameters=[CHECK_ID], responses={"200": {"description": "Result: up or down, with the runner's output"}})
def run_synthetic_check(id: int):
    result = call_worker("apichecks", "checks.run", {"id": id}, user=g.user)
    record("api.checks.run", str(id), result.get("status", ""))
    return jsonify(result)
