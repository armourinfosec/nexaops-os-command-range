"""Monitoring-agent SOAP service: check scripts installed on the agents (worker: scripts-agent-01)."""
from __future__ import annotations

from ..common import call_worker, record
from . import Call, Service, SoapFault, required

service = Service(
    name="CheckScripts",
    namespace="urn:nexaops:agent:checkscripts:v1",
    title="NexaOps Check Scripts Service",
    description="Lists the check scripts installed on a monitoring agent and validates a check definition "
                "before it is added to a schedule: the agent runs the check once with the given arguments. "
                "A valid check answers valid=true; a failing check answers with a SOAP fault that explains why.",
)


@service.operation("ListChecks")
def list_checks(call: Call) -> dict:
    return {"checks": call_worker("soapscripts", "checks.list", {}, user=call.user).get("checks", [])}


@service.operation("ValidateCheck")
def validate_check(call: Call) -> dict:
    name = required(call, "checkName")
    arguments = call.text("arguments")
    result = call_worker("soapscripts", "checks.validate", {"checkName": name, "arguments": arguments},
                         user=call.user)
    record("soap.checkscripts.validate", name[:64], f"arguments={arguments}"[:200])
    if result.get("valid"):
        return {"checkName": result.get("checkName", name), "valid": True}
    raise SoapFault("Server", f"Check {name} failed validation (exit status {result.get('exitCode')}).",
                    "\n".join(result.get("errors") or []))
