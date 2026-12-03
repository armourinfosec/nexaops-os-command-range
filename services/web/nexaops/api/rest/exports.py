"""Automation API: audit trail exports (worker: exportjobs-gql-01). Administrators only.

The ops console's export jobs (GraphQL ``createExportJob``) write the access audit trail into the export folder;
auditors' scripts and the SIEM collector download the files here.
"""
from __future__ import annotations

import io

from flask import g, jsonify, send_file

from ...auth import ROLE_RANK
from ..common import AgentError, call_worker, record
from . import ApiError, error, path_param, route

ADMIN_ONLY = "Export jobs are an administrator feature."


def _admin() -> None:
    if ROLE_RANK.get(g.user["role"], 0) < ROLE_RANK["Administrator"]:
        raise ApiError(403, "forbidden", ADMIN_ONLY)


@route("/v2/exports", ["GET"], summary="List audit trail exports", tags=["Administration"],
       description=("Files in the export folder, written by the ops console's export jobs (GraphQL "
                    "`createExportJob`). Administrators only."),
       responses={"200": {"description": "Export files"}, "403": {"description": "The caller is not an administrator"}})
def export_files():
    _admin()
    return jsonify(call_worker("gqlexports", "exports.files", {}, user=g.user))


@route("/v2/exports/<file>", ["GET"], summary="Download an audit trail export", tags=["Administration"],
       description="One file from the export folder, as written by its export job. Administrators only.",
       parameters=[path_param("file", "Export file name", "audit-2026-11.csv")],
       responses={"200": {"description": "The export file"}, "403": {"description": "The caller is not an administrator"},
                  "404": {"description": "No such export"}})
def export_file_download(file: str):
    _admin()
    try:
        result = call_worker("gqlexports", "exports.fetch", {"name": file}, user=g.user)
    except AgentError as exc:
        if exc.kind == "rejected":
            return error(404, "not_found", exc.message)
        raise
    name = result.get("name") or file
    record("api.exports.download", name)
    mimetype = "application/json" if name.endswith(".json") else "text/csv"
    return send_file(io.BytesIO((result.get("content") or "").encode()), mimetype=mimetype, as_attachment=True,
                     download_name=name)
