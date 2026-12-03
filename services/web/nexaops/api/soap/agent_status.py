"""Monitoring-agent SOAP service: AgentStatus (worker: auth-agent-01).

Every request must carry a WS-Security UsernameToken with a wsu:Created timestamp; the worker refuses tokens
older than five minutes (replayed requests) before it answers.
"""
from __future__ import annotations

from ..common import call_worker, record
from . import Call, Service, SoapFault, required

service = Service(
    name="AgentStatus",
    namespace="urn:nexaops:agent:status:v1",
    title="NexaOps Agent Status service (SOAP 1.1)",
    description=("Reports the health of the monitoring agents (state, version, queue depth, last heartbeat). "
                 "Requests carry a WS-Security UsernameToken with wsu:Created; tokens older than five minutes "
                 "are refused as replays."),
)


def _token(call: Call) -> str:
    created = call.security.get("created", "")
    if not created:
        raise SoapFault("Client", "The UsernameToken must carry a wsu:Created timestamp.")
    return created


def _fresh(result: dict) -> dict:
    if result.get("token") != "fresh":
        raise SoapFault("Client", "The security token has expired: wsu:Created must be within the last five "
                                  "minutes (UTC).")
    return result


@service.operation("ListAgents")
def list_agents(call: Call) -> dict:
    result = _fresh(call_worker("soapauth", "status.list", {"created": _token(call)}, user=call.user))
    record("soap.status.list", "", f"{result.get('count', 0)} agents")
    return {"agents": result.get("agents", []), "count": result.get("count", 0)}


@service.operation("GetAgentStatus")
def get_agent_status(call: Call) -> dict:
    name = required(call, "agentName")
    result = _fresh(call_worker("soapauth", "status.get", {"agentName": name, "created": _token(call)},
                                user=call.user))
    record("soap.status.get", name)
    return {"agent": result.get("agent", {})}
