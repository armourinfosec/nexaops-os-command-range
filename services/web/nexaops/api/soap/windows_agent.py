"""Monitoring-agent SOAP service for Windows sites: Windows service status (worker: win-agent-02)."""
from __future__ import annotations

from ..common import call_worker, record
from . import Call, Service, required

service = Service(
    name="WindowsAgent",
    namespace="urn:nexaops:agent:windows:v1",
    title="NexaOps Windows Monitoring Agent Service",
    description="Windows site agents report the state of Windows services to the monitoring console. "
                "SOAP 1.2 only (application/soap+xml; action=\"urn:nexaops:agent:windows:v1/GetServiceStatus\").",
    versions=("1.2",),
)


@service.operation("GetServiceStatus")
def get_service_status(call: Call) -> dict:
    name = required(call, "serviceName")
    result = call_worker("soapwin", "services.status", {"serviceName": name}, user=call.user)
    record("soap.windowsagent.status", name[:120])
    return {"serviceName": result.get("serviceName", name), "state": result.get("state", "UNKNOWN"),
            "exitCode": result.get("exitCode", 0), "agent": result.get("agent", ""),
            "output": result.get("output", [])}
