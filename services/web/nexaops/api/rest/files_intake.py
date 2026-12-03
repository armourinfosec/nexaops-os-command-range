"""Automation API: file intake (worker: files-api-01)."""
from __future__ import annotations

import base64

from flask import g, jsonify

from ..common import call_worker, record
from . import error, path_param, route

MAX_FILE = 1024 * 1024


@route("/v2/files/<name>", ["PUT"], summary="Upload a file to the intake inbox", tags=["Files"],
       description=("Stores the request body as a file named by the last path segment and returns the intake "
                    "checks (SHA-256 checksum and size). Send the raw bytes, up to 1 MB, as "
                    "`application/octet-stream`; uploading the same name again replaces the file."),
       parameters=[path_param("name", "File name in the inbox", "agent-fra1.conf")],
       body={"content_types": ("application/octet-stream",)},
       responses={"201": {"description": "File stored and checked"}, "400": {"description": "Invalid request"},
                  "413": {"description": "File larger than 1 MB"}, "415": {"description": "Wrong content type"}})
def inbox_upload(name: str):
    data = g.api_body or b""
    if not data:
        return error(400, "missing_body", "The request body (the file) is empty.")
    if len(data) > MAX_FILE:
        return error(413, "payload_too_large", "Files up to 1 MB are accepted.")
    result = call_worker("apifiles", "files.ingest",
                         {"name": name, "content_b64": base64.b64encode(data).decode("ascii")}, user=g.user)
    record("api.files.upload", name, f"{len(data)} bytes")
    response = jsonify(result)
    response.status_code = 201
    return response


@route("/v2/files", ["GET"], summary="List the intake inbox", tags=["Files"],
       description="Files waiting in the intake inbox.", responses={"200": {"description": "Inbox files"}})
def inbox_files():
    return jsonify(call_worker("apifiles", "files.list", {}, user=g.user))
