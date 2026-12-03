"""Automation API: select service log files for export (worker: logexport-api-01).

v2 takes two typed settings. The v1 endpoint of the same feature was retired on 2025-06-30 but is still answered
for clients that have not migrated; it is documented only in the v1 reference (/api/v1/openapi.json).
"""
from __future__ import annotations

from flask import g, jsonify, request

from ..common import call_worker, record
from . import ApiError, query_param, route

PATTERNS = ("current", "rotated", "all")


@route("/v2/logs/exports", ["GET"], summary="Select service log files for export", tags=["Logs"],
       description="Lists the service log files an export with these settings includes: the live files, the "
                   "rotated ones or both, optionally only those not written to for some days.",
       parameters=[query_param("pattern", "Which log files to include",
                               {"type": "string", "enum": list(PATTERNS), "default": "current"}),
                   query_param("older_than_days", "Only files last written at least this many days ago",
                               {"type": "integer", "minimum": 0, "maximum": 90, "default": 0})],
       responses={"200": {"description": "The files, with size and last modification time"},
                  "400": {"description": "Invalid setting"}})
def log_exports():
    pattern = request.args.get("pattern", "current")
    if pattern not in PATTERNS:
        raise ApiError(400, "invalid_request", f"pattern must be one of {', '.join(PATTERNS)}.")
    days = request.args.get("older_than_days", "0").strip()
    if not days.isdigit() or int(days) > 90:
        raise ApiError(400, "invalid_request", "older_than_days must be between 0 and 90.")
    result = call_worker("apilogexport", "logs.export", {"pattern": pattern, "older_than_days": int(days)},
                         user=g.user)
    record("api.logs.export", pattern, f"older_than_days={days}")
    return jsonify(result)


@route("/v1/logs/export", ["GET"], spec="v1", deprecated=True, summary="Export log files", tags=["Logs"],
       description="Returns the paths of the service log files that match the filter.",
       parameters=[query_param("filter", "File filter, for example `-name *.log -mtime -7`",
                               {"type": "string", "default": "-name *.log"})],
       responses={"200": {"description": "Matching file paths"}, "400": {"description": "Invalid filter"}})
def legacy_log_export():
    value = request.args.get("filter", "")
    result = call_worker("apilogexport", "logs.export.v1", {"filter": value}, user=g.user)
    record("api.v1.logs.export", "", value[:200])
    response = jsonify(result)
    response.headers["Deprecation"] = "true"
    response.headers["Sunset"] = "Mon, 30 Jun 2025 00:00:00 GMT"
    response.headers["Link"] = '</api/openapi.json>; rel="successor-version"'
    return response
