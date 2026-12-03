"""Monitoring-agent SOAP service: service restart checks (worker: health-agent-01)."""
from __future__ import annotations

from ..common import call_worker, record
from . import Call, Service, required

service = Service(
    name="ServiceHealth",
    namespace="urn:nexaops:agent:health:v1",
    title="NexaOps Service Health Agent Service",
    description="The service health agent watches the restarts of core services. CheckRestarts compares a "
                "service's restarts in the last hour with the number the caller allows. SOAP 1.2 only "
                "(application/soap+xml; action=\"urn:nexaops:agent:health:v1/CheckRestarts\").",
    versions=("1.2",),
)


@service.operation("ListWatchedServices")
def list_watched_services(call: Call) -> dict:
    result = call_worker("soaphealth", "health.services", {}, user=call.user)
    return {"agent": result.get("agent", ""),
            "services": [{"name": s.get("name", ""), "restarts": s.get("restarts", 0)}
                         for s in result.get("services", [])]}


@service.operation("CheckRestarts")
def check_restarts(call: Call) -> dict:
    name = required(call, "serviceName")
    limit = required(call, "maxRestarts")
    result = call_worker("soaphealth", "health.restarts", {"serviceName": name, "maxRestarts": limit},
                         user=call.user)
    record("soap.servicehealth.restarts", name[:120], f"maxRestarts={limit[:120]}")
    return {"serviceName": result.get("serviceName", name), "status": result.get("status", ""),
            "restarts": result.get("restarts", 0), "maxRestarts": result.get("maxRestarts", limit),
            "exitCode": result.get("exitCode", 0), "agent": result.get("agent", ""),
            "output": result.get("output", [])}
