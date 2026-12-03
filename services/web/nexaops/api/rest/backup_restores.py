"""Automation API: configuration backup restores (worker: restore-api-01).

Engineers restore a configuration backup into the restore area to compare it with the live files. A restore may
carry a few extra tar options; the worker applies the restore policy before tar runs.
"""
from __future__ import annotations

from flask import g, jsonify

from ..common import call_worker, record
from . import path_param, route

SET_PARAM = path_param("set", "Backup set: operations or network", "operations")

RESTORE_SCHEMA = {
    "type": "object",
    "required": ["archive"],
    "additionalProperties": False,
    "properties": {
        "archive": {"type": "string", "minLength": 1, "maxLength": 120,
                    "description": "Archive name from GET /v2/backups/{set}/archives"},
        "options": {"type": "array", "items": {"type": "string", "minLength": 1, "maxLength": 80},
                    "description": ("Extra tar options for the restore, for example `--strip-components=1`, "
                                    "`--wildcards` or `--exclude=*.bak`. The restore policy accepts long options "
                                    "only, up to four, and refuses the options that run programs or change paths.")},
    },
    "example": {"archive": "ops-config-20261129.tar.gz", "options": ["--strip-components=1"]},
}


@route("/v2/backups/<set>/archives", ["GET"], summary="List the archives of a backup set", tags=["Backups"],
       description="Configuration backups of a set (tar.gz), newest last, with their size and file count.",
       parameters=[SET_PARAM],
       responses={"200": {"description": "The archives"}, "400": {"description": "Unknown backup set"}})
def list_backup_set_archives(set: str):  # noqa: A002 - path parameter name
    return jsonify(call_worker("apirestore", "backups.archives", {"set": set}, user=g.user))


@route("/v2/backups/<set>/restores", ["POST"], summary="Restore a configuration backup", tags=["Backups"],
       description=("Extracts an archive of the set into a new folder of the restore area "
                    "(`/srv/agent/restore/RST-…`) and lists the restored files with tar's messages."),
       parameters=[SET_PARAM], body={"schema": RESTORE_SCHEMA, "content_types": ("application/json",)},
       responses={"201": {"description": "Restored"}, "400": {"description": "Refused by the restore policy, "
                                                                            "or tar failed"},
                  "422": {"description": "The body does not match the schema"}})
def create_backup_restore(set: str):  # noqa: A002 - path parameter name
    body = g.api_body or {}
    options = body.get("options") or []
    result = call_worker("apirestore", "restore.run",
                         {"set": set, "archive": body.get("archive", ""), "options": options}, user=g.user)
    record("api.backups.restore", f"{set}/{body.get('archive', '')}"[:160], " ".join(map(str, options))[:200])
    response = jsonify(result)
    response.status_code = 201
    return response
