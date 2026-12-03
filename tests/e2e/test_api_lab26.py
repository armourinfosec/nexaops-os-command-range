"""Lab 26 soap-wssecurity-created-timing, end to end through the NexaOps port (the gateway) with the API key from
My account: a command substitution in the UsernameToken's wsu:Created runs blind, seen only as a delay."""
from __future__ import annotations

import time
from datetime import datetime, timezone

from conftest import secure_then_restore

LAB = "soap-wssecurity-created-timing"
NS = "urn:nexaops:agent:status:v1"
GET = "<t:GetAgentStatus><agentName>fra1-mon-01</agentName></t:GetAgentStatus>"


def now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def status(api, created):
    started = time.monotonic()
    response = api.soap("AgentStatus", NS, GET, action=f"{NS}/GetAgentStatus", created=created)
    return response, time.monotonic() - started


def test_lab26_soap_wssecurity_created_timing(api, academy):
    academy.fresh(LAB)

    wsdl = api.get("/soap/AgentStatus?wsdl", auth=False)
    assert wsdl.status_code == 200 and "wsu:Created" in wsdl.text and 'element="wsse:Security"' in wsdl.text
    ok, took = status(api, now())
    assert ok.status_code == 200 and "<name>fra1-mon-01</name>" in ok.text and took < 3, ok.text
    listed = api.soap("AgentStatus", NS, "<t:ListAgents/>", action=f"{NS}/ListAgents", created=now())
    assert listed.status_code == 200 and "<count>5</count>" in listed.text
    expired, _ = status(api, "2025-01-01T00:00:00Z")
    assert expired.status_code == 500 and "The security token has expired" in expired.text
    missing = api.soap("AgentStatus", NS, GET, action=f"{NS}/GetAgentStatus")
    assert missing.status_code == 500 and "must carry a wsu:Created" in missing.text
    wrong_key = api.soap("AgentStatus", NS, GET, action=f"{NS}/GetAgentStatus", created=now(),
                         password="nxo_live_" + "0" * 32)
    assert "Authentication failed" in wrong_key.text

    blind, took = status(api, "$(sleep 5)" + now())
    assert blind.status_code == 200 and "<state>healthy</state>" in blind.text, blind.text
    assert "svc-agent" not in blind.text
    assert took >= 4.5, f"no observable delay ({took:.1f}s)"
    academy.wait_solved(LAB, 10)

    def replay():
        refused, took = status(api, "$(sleep 5)" + now())
        assert refused.status_code == 500 and "wsu:Created must be a UTC timestamp" in refused.text, refused.text
        assert took < 4, "secure implementation still delayed"

    def still_works():
        fine, _ = status(api, now())
        assert fine.status_code == 200 and "<name>fra1-mon-01</name>" in fine.text

    secure_then_restore(academy, LAB, replay, still_works=still_works)
