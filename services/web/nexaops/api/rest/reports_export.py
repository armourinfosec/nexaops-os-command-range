"""Automation API: report exports (worker: report-api-01)."""
from __future__ import annotations

import base64
import io

from flask import g, jsonify, send_file

from ..common import AgentError, call_worker, record
from . import error, path_param, route

DATE = r"\d{4}-\d{2}-\d{2}"

EXPORT_SCHEMA = {
    "type": "object",
    "required": ["type", "period", "output"],
    "additionalProperties": False,
    "properties": {
        "type": {"type": "string", "enum": ["availability", "incidents", "capacity", "inventory"],
                 "description": "Report to export"},
        "period": {
            "type": "object",
            "required": ["from", "to"],
            "additionalProperties": False,
            "properties": {"from": {"type": "string", "pattern": DATE, "description": "First day (YYYY-MM-DD)"},
                           "to": {"type": "string", "pattern": DATE, "description": "Last day (YYYY-MM-DD)"}},
        },
        "output": {
            "type": "object",
            "required": ["title"],
            "additionalProperties": False,
            "properties": {"title": {"type": "string", "minLength": 1, "maxLength": 200,
                                     "description": "Title printed at the top of the report"},
                           "format": {"type": "string", "enum": ["text", "gzip"], "default": "text",
                                      "description": "Plain text, or gzip-compressed text"}},
        },
    },
    "example": {"type": "availability", "period": {"from": "2026-11-01", "to": "2026-11-30"},
                "output": {"title": "November availability", "format": "text"}},
}


@route("/v2/reports", ["POST"], summary="Export an operational report", tags=["Reports"],
       description=("Runs the report engine for a period and stores the export in the report export folder. "
                    "Download it from `GET /v2/reports/files/{name}`."),
       body={"schema": EXPORT_SCHEMA, "content_types": ("application/json",)},
       responses={"201": {"description": "Export created"}, "400": {"description": "Invalid request"},
                  "422": {"description": "The body does not match the schema"}})
def report_export():
    body = g.api_body or {}
    period = body.get("period") or {}
    output = body.get("output") or {}
    result = call_worker("apireport", "reports.export",
                         {"type": body.get("type"), "period_from": period.get("from"), "period_to": period.get("to"),
                          "title": output.get("title"), "format": output.get("format", "text")}, user=g.user)
    record("api.reports.export", result.get("file", ""), f"type={body.get('type')}")
    result["download"] = f"/api/v2/reports/files/{result.get('file', '')}"
    response = jsonify(result)
    response.status_code = 201
    response.headers["Location"] = result["download"]
    return response


@route("/v2/reports/files", ["GET"], summary="List report exports", tags=["Reports"],
       description="Files in the report export folder, oldest first.",
       responses={"200": {"description": "Export files"}})
def report_files():
    return jsonify(call_worker("apireport", "reports.files", {}, user=g.user))


@route("/v2/reports/files/<name>", ["GET"], summary="Download a report export", tags=["Reports"],
       parameters=[path_param("name", "Export file name", "EXP-20261201-0003.txt")],
       responses={"200": {"description": "The export file"}, "404": {"description": "No such export"}})
def report_file_download(name: str):
    try:
        result = call_worker("apireport", "reports.download", {"file": name}, user=g.user)
    except AgentError as exc:
        if exc.kind == "rejected":
            return error(404, "not_found", exc.message)
        raise
    record("api.reports.download", name)
    filename = result.get("file") or name
    mimetype = "application/gzip" if filename.endswith(".gz") else "text/plain"
    return send_file(io.BytesIO(base64.b64decode(result.get("content_b64") or "")), mimetype=mimetype,
                     as_attachment=True, download_name=filename)
