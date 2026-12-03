"""Monitoring-agent SOAP service: AlertRules (worker: alerts-agent-01).

Alert rules of the legacy monitoring integration. The body of CreateRule is strictly typed; where the rule's
notifications go is taken from the request's WS-Addressing ``ReplyTo`` header, as the integration always did
("reply to this endpoint when the rule fires"), and is stored with the rule.
"""
from __future__ import annotations

from ..common import call_worker, record
from . import Call, Service, SoapFault, required

WSA = "http://www.w3.org/2005/08/addressing"
ANONYMOUS = f"{WSA}/anonymous"
METRICS = ("cpu_percent", "memory_percent", "disk_used_percent", "load_15m", "http_5xx_rate", "queue_depth")

service = Service(
    name="AlertRules",
    namespace="urn:nexaops:agent:alertrules:v1",
    title="NexaOps Alert Rules service (SOAP 1.1)",
    description=("Lists, creates and tests the alert rules of the monitoring agents. A rule watches one metric "
                 "against a threshold. Notifications go to the WS-Addressing ReplyTo address of the request that "
                 "created the rule (urn:nexaops:notify:<channel> or an http:// webhook); without a ReplyTo header "
                 "they go to the on-call channel. TestRule sends a test notification now."),
)


RULE_FIELDS = ("ruleId", "name", "metric", "threshold", "notifyAddress", "createdBy")


def _rule(rule: dict) -> dict:
    """A rule's fields in the order of the WSDL's AlertRule type."""
    return {name: rule.get(name, "") for name in RULE_FIELDS}


def _reply_to(call: Call) -> str:
    """The wsa:ReplyTo/wsa:Address of the request ("" when absent or anonymous)."""
    if call.header is None:
        return ""
    address = call.header.find(f"{{{WSA}}}ReplyTo/{{{WSA}}}Address")
    value = (address.text or "").strip() if address is not None else ""
    return "" if value == ANONYMOUS else value


@service.operation("ListRules")
def list_rules(call: Call) -> dict:
    result = call_worker("soapalerts", "rules.list", {}, user=call.user)
    record("soap.alertrules.list", "", f"{len(result.get('rules', []))} rules")
    return {"rules": [_rule(rule) for rule in result.get("rules", [])]}


@service.operation("CreateRule")
def create_rule(call: Call) -> dict:
    name = required(call, "name", r"[A-Za-z0-9][A-Za-z0-9 ._-]{0,59}")
    metric = required(call, "metric")
    if metric not in METRICS:
        raise SoapFault("Client", f"metric must be one of {', '.join(METRICS)}.")
    threshold = required(call, "threshold", r"[+-]?[0-9]{1,9}")
    if not 0 <= int(threshold) <= 100000:
        raise SoapFault("Client", "threshold must be between 0 and 100000.")
    result = call_worker("soapalerts", "rules.create",
                         {"name": name, "metric": metric, "threshold": str(int(threshold)),
                          "replyTo": _reply_to(call)[:400]}, user=call.user)
    record("soap.alertrules.create", result.get("ruleId", ""), f"{metric} > {threshold}")
    return {"rule": _rule(result)}


@service.operation("TestRule")
def test_rule(call: Call) -> dict:
    rule_id = required(call, "ruleId", r"AR-[0-9]{3}")
    result = call_worker("soapalerts", "rules.test", {"ruleId": rule_id}, user=call.user)
    record("soap.alertrules.test", rule_id, f"delivered={result.get('delivered')}")
    return {"ruleId": result.get("ruleId", rule_id), "notifyAddress": result.get("notifyAddress", ""),
            "delivered": bool(result.get("delivered")), "exitCode": result.get("exitCode", 0),
            "output": result.get("output", []), "agent": result.get("agent", "")}
