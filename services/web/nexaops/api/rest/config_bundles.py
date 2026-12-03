"""Automation API: configuration bundles (worker: bundle-api-01).

v2 builds a bundle from a named preset. The v1 endpoint of the same feature was retired on 2025-06-30 but is
still answered for pipelines that have not migrated; it is documented only in the v1 reference
(/api/v1/openapi.json). Bundles are downloaded through the legacy SOAP service ConfigBundles (FetchBundle).
"""
from __future__ import annotations

from flask import g, jsonify

from ..common import call_worker, record
from . import path_param, route

PRESETS = ["agent", "haproxy", "logging", "nginx"]

PRESET_SCHEMA = {
    "type": "object",
    "required": ["preset"],
    "additionalProperties": False,
    "properties": {"preset": {"type": "string", "enum": PRESETS,
                              "description": "Which configuration to bundle"}},
    "example": {"preset": "nginx"},
}

PATHS_SCHEMA_V1 = {
    "type": "object",
    "required": ["paths"],
    "properties": {"paths": {"type": "array", "items": {"type": "string"},
                             "description": ("Configuration paths to include, relative to the configuration "
                                             "root, for example `nginx` or `haproxy/haproxy.cfg` (up to 8).")}},
    "example": {"paths": ["nginx/sites", "haproxy/haproxy.cfg"]},
}


def _created(result: dict):
    response = jsonify(result)
    response.status_code = 201
    response.headers["Location"] = f"/api/v2/config/bundles/{result.get('id', '')}"
    return response


@route("/v2/config/bundles", ["GET"], summary="List configuration bundles", tags=["Configuration"],
       description=("Bundles built so far, with their files. Download a bundle with the legacy ConfigBundles "
                    "service (SOAP): FetchBundle(bundleId), WSDL at /soap/ConfigBundles?wsdl."),
       responses={"200": {"description": "The bundles and the available presets"}})
def list_config_bundles():
    return jsonify(call_worker("apibundle", "bundles.list", {}, user=g.user))


@route("/v2/config/bundles", ["POST"], summary="Build a configuration bundle", tags=["Configuration"],
       description=("Collects the configuration files of a preset into a tar.gz bundle for support or a rebuild "
                    "pipeline. Download it with the legacy ConfigBundles service (SOAP), FetchBundle."),
       body={"schema": PRESET_SCHEMA, "content_types": ("application/json",)},
       responses={"201": {"description": "The bundle and its files"},
                  "422": {"description": "The body does not match the schema"}})
def create_config_bundle():
    preset = (g.api_body or {}).get("preset", "")
    result = call_worker("apibundle", "bundles.create", {"preset": preset}, user=g.user)
    record("api.config.bundle", result.get("id", ""), f"preset={preset}")
    return _created(result)


@route("/v2/config/bundles/<bundle_id>", ["GET"], summary="Get a configuration bundle", tags=["Configuration"],
       parameters=[path_param("bundle_id", "Bundle id", "CB-1001")],
       responses={"200": {"description": "The bundle"}, "400": {"description": "Unknown bundle"}})
def get_config_bundle(bundle_id: str):
    return jsonify(call_worker("apibundle", "bundles.get", {"bundleId": bundle_id}, user=g.user))


@route("/v1/config/bundles", ["POST"], spec="v1", deprecated=True, summary="Create a configuration bundle",
       tags=["Configuration"],
       description="Bundles the given configuration paths (relative to the configuration root) into a tar.gz.",
       body={"schema": PATHS_SCHEMA_V1, "content_types": ("application/json",)},
       responses={"201": {"description": "The bundle"}, "400": {"description": "Invalid paths"}})
def legacy_create_config_bundle():
    paths = (g.api_body or {}).get("paths")
    result = call_worker("apibundle", "bundles.create.v1", {"paths": paths}, user=g.user)
    shown = " ".join(map(str, paths)) if isinstance(paths, list) else str(paths)
    record("api.v1.config.bundle", result.get("id", ""), shown[:200])
    response = _created(result)
    response.headers["Deprecation"] = "true"
    response.headers["Sunset"] = "Mon, 30 Jun 2025 00:00:00 GMT"
    response.headers["Link"] = '</api/openapi.json>; rel="successor-version"'
    return response
