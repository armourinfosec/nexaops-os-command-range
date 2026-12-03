"""Monitoring-agent SOAP service: SnmpReach (worker: snmp-agent-01).

Partner monitoring tools ask whether the SNMP agent can reach a device before they add it to polling. Requests pass
the SOAP rule set first: the elements that reach the agent's ping — ``host`` and ``community`` — are screened for
shell characters, as they appear in the integration guide's requests (``<t:host>``, ``<tns:host>``).
"""
from __future__ import annotations

import re
from html import unescape

from ..common import call_worker, record
from . import Call, Service, required

NAMESPACE = "urn:nexaops:agent:snmpreach:v1"

# SOAP rule set, rule 933-SNMP: shell characters in the screened elements. The rule matches the elements as the
# integration guide writes them, decodes CDATA sections and character references inside them, and refuses the
# request if the decoded text holds a shell character.
SCREENED = re.compile(rb"<(t|tns):(host|community)\b[^>]*>(.*?)</\1:\2\s*>", re.S)
CDATA = re.compile(r"<!\[CDATA\[(.*?)\]\]>", re.S)
SHELL_CHARACTERS = re.compile(r"[;&|`$<>\r\n]")


def snmp_rules(raw: bytes) -> str | None:
    for match in SCREENED.finditer(raw):
        text = match.group(3).decode("utf-8", errors="replace")
        text = unescape(CDATA.sub(lambda m: m.group(1), text))
        found = SHELL_CHARACTERS.search(text)
        if found:
            element = f"{match.group(1).decode()}:{match.group(2).decode()}"
            return (f"Rule 933-SNMP: shell character {found.group(0)!r} in <{element}>. Device names and "
                    "communities are letters, digits, dots and hyphens.")
    return None


service = Service(
    name="SnmpReach",
    namespace=NAMESPACE,
    title="NexaOps SNMP Reachability service (SOAP 1.1)",
    description=("Checks that the SNMP agent can reach a device before it is added to SNMP polling: the agent "
                 "pings the device once and returns the output. Requests pass the SOAP rule set."),
    request_filter=snmp_rules,
)


@service.operation("ListTargets")
def list_targets(call: Call) -> dict:
    result = call_worker("soapsnmp", "snmp.targets", {}, user=call.user)
    return {"agent": result.get("agent", ""),
            "targets": [{"name": t.get("name"), "host": t.get("host"), "site": t.get("site"),
                         "community": t.get("community")} for t in result.get("targets", [])]}


@service.operation("CheckReach")
def check_reach(call: Call) -> dict:
    host = required(call, "host")
    community = required(call, "community")
    result = call_worker("soapsnmp", "snmp.reach", {"host": host, "community": community}, user=call.user)
    record("soap.snmpreach.check", host[:120], f"community={community[:40]}")
    return {"host": result.get("host", host), "community": result.get("community", community),
            "reachable": bool(result.get("reachable")), "exitCode": result.get("exitCode", 0),
            "agent": result.get("agent", ""), "output": result.get("output", [])}
