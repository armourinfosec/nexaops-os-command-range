"""Automation API: report schedules and their archives (worker: sched-api-01).

``GET /v2/reports/schedules`` lists the nightly report schedules and ``GET /v2/reports/exports/{file}`` downloads a
finished archive. The ops console renames a schedule's archive with ``PATCH /v2/reports/schedules/{id}`` and a
JSON merge patch (RFC 7396); that route was added for the console's own front end and never made it into the API
reference. Schedules run nightly or from the ops console (GraphQL ``runReportSchedule``).
"""
from __future__ import annotations

import base64
import io
import json

from flask import g, jsonify, send_file

from ..common import AgentError, call_worker, record
from . import ApiError, error, path_param, route

MERGE_PATCH = "application/merge-patch+json"
PATCHABLE = ("name", "archiveName")
SCHEDULE_ID = path_param("id", "Schedule id (see GET /v2/reports/schedules)", "RS-2041")


def _schedules():
    return call_worker("apisched", "schedules.list", {}, user=g.user).get("items") or []


def _public(item: dict) -> dict:
    return {key: item.get(key) for key in ("id", "name", "report", "cron", "archiveName", "owner", "lastRun")
            if key in item}


@route("/v2/reports/schedules", ["GET"], summary="List report schedules", tags=["Reports"],
       description=("Reports packed into an archive every night. A schedule runs at its `cron` time, or on demand "
                    "from the ops console (GraphQL `runReportSchedule`). Download finished archives from "
                    "`GET /v2/reports/exports/{file}`."),
       responses={"200": {"description": "Report schedules"}})
def list_report_schedules():
    items = [_public(item) for item in _schedules()]
    return jsonify({"items": items, "count": len(items)})


@route("/v2/reports/schedules/<id>", ["GET"], summary="Get a report schedule", tags=["Reports"],
       parameters=[SCHEDULE_ID],
       responses={"200": {"description": "The schedule"}, "404": {"description": "Unknown schedule"}})
def get_report_schedule(id: str):  # noqa: A002 - path parameter name
    for item in _schedules():
        if item["id"] == id.strip().upper():
            return jsonify(_public(item))
    raise ApiError(404, "not_found", "Unknown report schedule.")


# Not in the API reference: the console's front end renames archives with a JSON merge patch.
@route("/v2/reports/schedules/<id>", ["PATCH"], summary="Change a report schedule", tags=["Reports"],
       body={"content_types": (MERGE_PATCH,)}, documented=False)
def patch_report_schedule(id: str):  # noqa: A002 - path parameter name
    try:
        patch = json.loads((g.api_body or b"").decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise ApiError(400, "invalid_json", "The body must be a JSON merge patch (a JSON object).") from None
    if not isinstance(patch, dict):
        raise ApiError(400, "invalid_json", "The body must be a JSON merge patch (a JSON object).")
    unknown = sorted(set(patch) - set(PATCHABLE))
    if unknown:
        raise ApiError(422, "validation_failed", "Only name and archiveName can be changed.",
                       [f"body.{key} is not allowed" for key in unknown])
    if any(value is None for value in patch.values()):
        raise ApiError(422, "validation_failed", "name and archiveName cannot be removed.")
    if any(not isinstance(value, str) for value in patch.values()):
        raise ApiError(422, "validation_failed", "name and archiveName are strings.")
    try:
        item = call_worker("apisched", "schedules.update", {"id": id, **patch}, user=g.user)
    except AgentError as exc:
        if exc.kind == "rejected" and exc.message == "Unknown report schedule.":
            return error(404, "not_found", exc.message)
        raise
    record("api.reports.schedule.update", item.get("id", id),
           ", ".join(f"{k}={str(v)[:120]}" for k, v in patch.items()))
    return jsonify(_public(item))


@route("/v2/reports/exports", ["GET"], summary="List finished report archives", tags=["Reports"],
       description="Archives written by the report schedules, by name.",
       responses={"200": {"description": "Archive files"}})
def list_report_archives():
    return jsonify(call_worker("apisched", "exports.list", {}, user=g.user))


@route("/v2/reports/exports/<file>", ["GET"], summary="Download a finished report archive", tags=["Reports"],
       parameters=[path_param("file", "Archive file name", "weekly-capacity.tar.gz")],
       responses={"200": {"description": "The archive"}, "404": {"description": "No such archive"}})
def download_report_archive(file: str):
    try:
        result = call_worker("apisched", "exports.get", {"file": file}, user=g.user)
    except AgentError as exc:
        if exc.kind == "rejected":
            return error(404, "not_found", exc.message)
        raise
    record("api.reports.exports.download", file)
    name = result.get("file") or file
    mimetype = "application/gzip" if name.endswith(".gz") else "application/octet-stream"
    return send_file(io.BytesIO(base64.b64decode(result.get("content_b64") or "")), mimetype=mimetype,
                     as_attachment=True, download_name=name)
