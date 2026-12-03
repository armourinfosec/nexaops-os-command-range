"""Monitoring-agent SOAP service: AgentBundles (worker: bundle-agent-01)."""
from __future__ import annotations

from ..common import call_worker, record
from . import Call, Service, required

service = Service(
    name="AgentBundles",
    namespace="urn:nexaops:agent:bundles:v1",
    title="NexaOps Agent Bundles service (SOAP 1.1)",
    description=("Restores monitoring-agent configuration bundles (tar archives of check definitions and plugin "
                 "settings) into the agent's restore area. RestoreBundle takes the bundle name and an optional "
                 "array of extract options, such as --strip-components=1."),
)


@service.operation("ListBundles")
def list_bundles(call: Call) -> dict:
    return {"bundles": call_worker("soapbundle", "bundles.list", {}, user=call.user).get("bundles", [])}


@service.operation("RestoreBundle")
def restore_bundle(call: Call) -> dict:
    name = required(call, "bundleName")
    options = call.items("options")
    result = call_worker("soapbundle", "bundles.restore", {"bundleName": name, "options": options}, user=call.user)
    record("soap.bundles.restore", name, " ".join(options))
    return {"bundleName": result.get("bundle"), "restoredTo": result.get("restored_to"),
            "files": result.get("files", []), "exitCode": result.get("exit_code"),
            "output": result.get("output", [])}
