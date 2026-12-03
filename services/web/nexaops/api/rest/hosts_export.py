"""Automation API: export the server inventory as signed CSV (worker: export-api-01)."""
from __future__ import annotations

from flask import Response, g, jsonify, request

from ..common import call_worker, record
from . import query_param, route

FIELDS = ("hostname", "fqdn", "address", "site", "role", "os", "environment", "owner", "status")


@route("/v2/hosts/export", ["GET"], summary="Export the server inventory", tags=["Inventory"],
       description="Returns the selected inventory fields as CSV, in inventory column order and sorted by one of "
                   "them, with an HMAC-SHA256 signature for the CMDB import. `format=csv` answers with the file "
                   "itself (text/csv) and the signature in the `X-Export-Signature` header.",
       parameters=[query_param("fields", f"Comma-separated field names: {', '.join(FIELDS)}",
                               {"type": "string", "default": "hostname,address,site,status"}),
                   query_param("sort", "Field to sort by; must be one of the exported fields",
                               {"type": "string", "enum": list(FIELDS), "default": "hostname"}),
                   query_param("format", "json (default) or csv", {"type": "string", "enum": ["json", "csv"]})],
       responses={"200": {"description": "The CSV and its signature"},
                  "400": {"description": "Invalid field list or export failure"}})
def export_hosts():
    params = {"fields": request.args.get("fields", ""), "sort": request.args.get("sort", "")}
    result = call_worker("apiexport", "hosts.export", params, user=g.user)
    record("api.hosts.export", "", f"fields={params['fields']}"[:200])
    if request.args.get("format") == "csv":
        response = Response(result.get("content", ""), mimetype="text/csv")
        response.headers["Content-Disposition"] = 'attachment; filename="nexaops-hosts.csv"'
        response.headers["X-Export-Signature"] = result.get("signature", "")
        return response
    return jsonify(result)
