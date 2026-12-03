"""Monitoring-agent SOAP service: PackageVerify (worker: pkg-agent-01).

The agents ask this legacy service whether every file of a package manifest is a Debian package before they install
it. Manifests are uploaded by the release pipeline through the Automation API (``PUT
/api/v2/packages/manifests/{id}``, an internal route that is not in the OpenAPI document).
"""
from __future__ import annotations

from ..common import call_worker, record
from . import Call, Service, SoapFault, required

UPLOAD_HELP = "Upload manifests with PUT /api/v2/packages/manifests/{id}."

service = Service(
    name="PackageVerify",
    namespace="urn:nexaops:agent:packages:v1",
    title="NexaOps Package Verification service (SOAP 1.1)",
    description=("Checks package manifests for the monitoring agents: VerifyManifest reports the media type of "
                 "every file listed in a manifest and whether they are all Debian packages. ListPackages lists "
                 "the package files and the manifests on the service."),
)


@service.operation("ListPackages")
def list_packages(call: Call) -> dict:
    result = call_worker("soappkg", "packages.list", {}, user=call.user)
    return {"packages": result.get("packages", []), "manifests": result.get("manifests", [])}


@service.operation("VerifyManifest")
def verify_manifest(call: Call) -> dict:
    manifest_id = required(call, "manifestId")
    result = call_worker("soappkg", "manifest.verify", {"manifestId": manifest_id}, user=call.user)
    if not result.get("found"):
        raise SoapFault("Client", f"Manifest {result.get('manifestId', manifest_id[:32])} was not found.",
                        f"{UPLOAD_HELP} The body is text/plain, one package file per line.")
    record("soap.packages.verify", result.get("manifestId", ""), f"verified={result.get('verified')}")
    return {"manifestId": result.get("manifestId"), "name": result.get("name"), "files": result.get("files", []),
            "results": result.get("results", []), "verified": result.get("verified"),
            "signingKeyFile": result.get("signingKeyFile")}
