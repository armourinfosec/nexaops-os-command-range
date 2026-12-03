"""Monitoring-agent SOAP service: ConfigBundles (worker: bundle-api-01).

The legacy download channel for configuration bundles built with the Automation API: rebuild pipelines fetch a
bundle by id and get the tar.gz as base64.
"""
from __future__ import annotations

from ..common import call_worker, record
from . import Call, Service, required

service = Service(
    name="ConfigBundles",
    namespace="urn:nexaops:agent:configbundles:v1",
    title="NexaOps Configuration Bundles service (SOAP 1.1)",
    description=("Downloads configuration bundles built with the Automation API (POST /api/v2/config/bundles). "
                 "FetchBundle returns the bundle (tar.gz) as base64."),
)


@service.operation("ListBundles")
def list_config_bundles(call: Call) -> dict:
    result = call_worker("apibundle", "bundles.list", {}, user=call.user)
    return {"bundles": [{"bundleId": b.get("id", ""), "source": b.get("source", ""), "size": b.get("size", 0),
                         "created": b.get("created", "")} for b in result.get("bundles", [])]}


@service.operation("FetchBundle")
def fetch_config_bundle(call: Call) -> dict:
    bundle_id = required(call, "bundleId")
    result = call_worker("apibundle", "bundles.fetch", {"bundleId": bundle_id}, user=call.user)
    record("soap.configbundles.fetch", bundle_id[:40])
    return {"bundleId": result.get("bundle_id", ""), "fileName": result.get("file_name", ""),
            "size": result.get("size", 0), "files": result.get("files", []),
            "content": result.get("content_b64", "")}
