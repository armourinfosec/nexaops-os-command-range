"""Automation API: page through the log archive (worker: logs-api-01).

The worker answers with the position of the next page (a file of the archive and a line). Clients get that
position as an opaque cursor and send it back unchanged to continue.
"""
from __future__ import annotations

import base64
import binascii
import json

from flask import g, jsonify, request

from ..common import call_worker, record
from . import ApiError, path_param, query_param, route

SOURCES = ("application", "auth", "network", "backup")


def encode_cursor(position: dict) -> str:
    raw = json.dumps({"file": position["file"], "offset": position["offset"]}, separators=(",", ":"))
    return base64.urlsafe_b64encode(raw.encode()).decode().rstrip("=")


def decode_cursor(cursor: str) -> tuple[str, int]:
    try:
        data = json.loads(base64.urlsafe_b64decode(cursor + "=" * (-len(cursor) % 4)))
    except (ValueError, binascii.Error):
        data = None
    if not isinstance(data, dict) or not isinstance(data.get("file"), str) or not isinstance(data.get("offset"), int):
        raise ApiError(400, "invalid_cursor", "The cursor is not valid. Use the next_cursor of a previous page.")
    return data["file"], data["offset"]


@route("/v2/logs/<source>/entries", ["GET"], summary="Read archived log entries", tags=["Logs"],
       description="Returns archived entries of a log source, newest day first. Continue with the `next_cursor` "
                   "of the answer until it is null; cursors are opaque.",
       parameters=[path_param("source", "application, auth, network or backup", "application"),
                   query_param("limit", "Entries per page (1-200)",
                               {"type": "integer", "minimum": 1, "maximum": 200, "default": 50}),
                   query_param("cursor", "The next_cursor of the previous page")],
       responses={"200": {"description": "A page of entries and the cursor of the next page"},
                  "400": {"description": "Invalid source, limit or cursor"}})
def log_entries(source: str):
    if source not in SOURCES:
        raise ApiError(404, "not_found", f"Unknown log source. Sources: {', '.join(SOURCES)}.")
    params = {"source": source, "limit": request.args.get("limit", "50"), "file": "", "offset": 1}
    cursor = request.args.get("cursor", "").strip()
    if cursor:
        params["file"], params["offset"] = decode_cursor(cursor)
    result = call_worker("apilogs", "logs.entries", params, user=g.user)
    following = result.pop("next", None)
    result["next_cursor"] = encode_cursor(following) if following else None
    record("api.logs.entries", source, f"file={result.get('file', '')}"[:200])
    return jsonify(result)
