"""Automation API: host imports (worker: import-api-01).

A host import is a ZIP archive of CSV host lists (hostname, site, role), uploaded as multipart/form-data. NexaOps
checks the upload itself — a plain ``.zip`` name, at most 1 MB, a ZIP signature — before the import service
unpacks and identifies the entries.
"""
from __future__ import annotations

import base64
import re

from flask import g, jsonify, request

from ..common import call_worker, record
from . import error, route

MAX_ARCHIVE = 1024 * 1024
ARCHIVE_NAME = re.compile(r"[A-Za-z0-9._-]{1,100}\.zip")
ZIP_SIGNATURE = b"PK\x03\x04"


@route("/v2/inventory/imports", ["POST"], summary="Import hosts from a ZIP of CSV files", tags=["Inventory"],
       description=("Uploads a host import: a ZIP archive (field `archive`, multipart/form-data, up to 1 MB) of CSV "
                    "files with the columns hostname, site and role. Each entry is identified and its rows are "
                    "counted; the answer lists the entries and the import id."),
       body={"content_types": ("multipart/form-data",)},
       responses={"201": {"description": "Archive imported"}, "400": {"description": "Invalid archive"},
                  "413": {"description": "Archive larger than 1 MB"},
                  "415": {"description": "Not multipart/form-data"}})
def host_import():
    upload = request.files.get("archive")
    if upload is None or not upload.filename:
        return error(400, "missing_file", "Send the archive as the multipart field `archive`.")
    if not ARCHIVE_NAME.fullmatch(upload.filename):
        return error(400, "invalid_file_name", "The archive must be a .zip file with a plain name "
                     "(letters, digits, dots, dashes and underscores).")
    data = upload.read(MAX_ARCHIVE + 1)
    if len(data) > MAX_ARCHIVE:
        return error(413, "payload_too_large", "Archives up to 1 MB are accepted.")
    if not data.startswith(ZIP_SIGNATURE):
        return error(400, "not_a_zip", "The upload is not a ZIP archive.")
    result = call_worker("apiimport", "imports.process",
                         {"archive": upload.filename, "content_b64": base64.b64encode(data).decode("ascii")},
                         user=g.user, timeout=60)
    record("api.inventory.import", upload.filename, f"{len(data)} bytes, {len(result.get('entries', []))} entries")
    response = jsonify(result)
    response.status_code = 201
    return response


@route("/v2/inventory/imports", ["GET"], summary="List host imports", tags=["Inventory"],
       description="Earlier host imports, newest first.", responses={"200": {"description": "Imports"}})
def host_imports():
    return jsonify(call_worker("apiimport", "imports.list", {}, user=g.user))
