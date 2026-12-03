"""Monitoring-agent SOAP service: AgentDiagnostics (worker: legacy-agent-01)."""
from __future__ import annotations

from ..common import call_worker, record
from . import Call, Service, required

service = Service(
    name="AgentDiagnostics",
    namespace="urn:nexaops:agent:diagnostics:v1",
    title="NexaOps Agent Diagnostics service (SOAP 1.1)",
    description=("Diagnostics for the monitoring agents and the integration scripts written for them. PingHost "
                 "pings a host from the core datacenter and returns the probe's output."),
)


@service.operation("PingHost")
def ping_host(call: Call) -> dict:
    host = required(call, "hostName")
    count = call.text("count").strip() or "2"
    result = call_worker("soapping", "soap.ping", {"hostName": host, "count": count}, user=call.user)
    record("soap.diagnostics.ping", host)
    return {"hostName": result.get("hostName", host), "reachable": bool(result.get("reachable")),
            "exitCode": result.get("exitCode", 0), "durationMs": result.get("durationMs", 0),
            "probe": result.get("probe", ""), "output": result.get("output", [])}
