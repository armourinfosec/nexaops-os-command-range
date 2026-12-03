"""Automation API: backup catalog administration (worker: catalog-agent-01).

``POST /v2/admin/backup-catalog/rebuild`` rebuilds the backup catalog the ``BackupCatalog`` SOAP service serves,
from the backup sets and their labels, without waiting for the nightly run. Only administrators may rebuild it.
"""
from __future__ import annotations

from flask import g, jsonify

from ...auth import ROLE_RANK
from ..common import call_worker, record
from . import ApiError, route

ADMIN_ONLY = "Rebuilding the backup catalog is an administrator task."


@route("/v2/admin/backup-catalog/rebuild", ["POST"], summary="Rebuild the backup catalog", tags=["Administration"],
       description=("Rebuilds the backup catalog from the backup sets and their labels now, instead of at the "
                    "nightly run, so that partner tools reading it through the `BackupCatalog` SOAP service see "
                    "the latest labels. Administrators only."),
       responses={"200": {"description": "The catalog was rebuilt"},
                  "403": {"description": "The caller is not an administrator"}})
def rebuild_backup_catalog():
    if ROLE_RANK.get(g.user["role"], 0) < ROLE_RANK["Administrator"]:
        raise ApiError(403, "forbidden", ADMIN_ONLY)
    result = call_worker("soapcatalog", "catalog.rebuild", {}, user=g.user)
    record("api.admin.backup-catalog.rebuild", "catalog", f"sets={result.get('sets', 0)}")
    return jsonify({"rebuilt": True, "agent": result.get("agent", ""), "sets": result.get("sets", 0),
                    "builtAt": result.get("builtAt"), "warnings": result.get("warnings", [])})
