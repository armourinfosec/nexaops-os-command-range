"""Automation API: package manifest upload (worker: pkg-agent-01).

The release pipeline uploads the package manifest of a release before the agents verify it with the legacy
PackageVerify SOAP service. The route was added for the pipeline only and is left out of the OpenAPI document.
"""
from __future__ import annotations

from flask import g, jsonify

from ..common import call_worker, record
from . import error, route

MAX_MANIFEST = 8 * 1024


@route("/v2/packages/manifests/<manifest_id>", ["PUT"], summary="Upload a package manifest", tags=["Packages"],
       description=("Stores a release's package manifest (text/plain, one package file per line, for example "
                    "packages/nginx_1.24.0-1_amd64.deb). The PackageVerify service checks it."),
       body={"content_types": ("text/plain",)}, documented=False,
       responses={"200": {"description": "Manifest stored"}, "400": {"description": "Invalid manifest"}})
def put_manifest(manifest_id: str):
    raw = g.api_body if isinstance(g.api_body, (bytes, bytearray)) else b""
    if len(raw) > MAX_MANIFEST:
        return error(413, "payload_too_large", "Manifests up to 8 KB are accepted.")
    result = call_worker("soappkg", "manifest.put",
                         {"manifestId": manifest_id[:32], "content": raw.decode("utf-8", "replace")}, user=g.user)
    record("api.packages.manifest.put", result.get("manifestId", ""), f"lines={len(result.get('lines', []))}")
    return jsonify(result)
