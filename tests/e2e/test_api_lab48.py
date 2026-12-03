"""Lab 48 soap-alert-rule-replyto, end to end through the NexaOps port (the gateway) with the operator's API key.

Resets the lab in vulnerable mode, creates and tests a normal rule (the ReplyTo header becomes its notification
address) and checks the address check's refusals, then runs the walkthrough's solution script
(labs/soap-alert-rule-replyto/solve.py): a ReplyTo address with &#10;whoami, stored by CreateRule and run by
TestRule, which solves the lab. Replays the script against the secure build (it must fail there and the lab stays
unsolved) and leaves the lab reset in vulnerable mode.
"""
from __future__ import annotations

import re

from conftest import run_solution, secure_then_restore

LAB = "soap-alert-rule-replyto"
NS = "urn:nexaops:agent:alertrules:v1"
WSA = "http://www.w3.org/2005/08/addressing"
CREATE = ("<t:CreateRule><name>Web 5xx</name><metric>http_5xx_rate</metric><threshold>5</threshold>"
          "</t:CreateRule>")


def test_lab48_soap_alert_rule_replyto(api, academy):
    academy.fresh(LAB)
    state = academy.status(LAB)
    assert state["deployed"] is True and state["agent_online"] is True

    def soap(operation, body, reply_to=None):
        envelope = api.envelope(NS, body)
        if reply_to is not None:
            header = f'<wsa:ReplyTo xmlns:wsa="{WSA}"><wsa:Address>{reply_to}</wsa:Address></wsa:ReplyTo>'
            envelope = envelope.replace("</soapenv:Header>", header + "</soapenv:Header>")
        return api.soap("AlertRules", NS, "", action=f"{NS}/{operation}", raw=envelope)

    def create(reply_to):
        return soap("CreateRule", CREATE, reply_to)

    wsdl = api.get("/soap/AlertRules?wsdl", auth=False)
    assert wsdl.status_code == 200 and '<wsdl:part name="ReplyTo" element="wsa:ReplyTo"/>' in wsdl.text
    listed = soap("ListRules", "<t:ListRules/>")
    assert listed.status_code == 200 and re.findall(r"<ruleId>(AR-\d+)</ruleId>", listed.text) == [
        "AR-101", "AR-102", "AR-103"]
    created = create("http://hooks.nexaops.internal/alerts/web")
    assert created.status_code == 200, created.text
    rule = re.search(r"<ruleId>(AR-\d+)</ruleId>", created.text).group(1)
    tested = soap("TestRule", f"<t:TestRule><ruleId>{rule}</ruleId></t:TestRule>")
    assert "<delivered>true</delivered>" in tested.text
    assert "<item>nxo-notify: delivered to http://hooks.nexaops.internal/alerts/web (webhook queue)</item>" in tested.text
    for address in ("urn:x;whoami", "urn:x$(whoami)", "urn:x whoami", "ftp://x"):
        refused = create(address)
        assert refused.status_code == 500 and "<faultcode>soap:Client</faultcode>" in refused.text
        assert "The ReplyTo address" in refused.text
    assert not academy.status(LAB)["agent_solved"]

    proc = run_solution(LAB)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "CreateRule takes a wsa:ReplyTo header" in proc.stdout
    assert "    nxo-notify: delivered to urn:nexaops:notify:ops-oncall (on-call routing)" in proc.stdout
    assert "[+] whoami on alerts-agent-01: svc-agent" in proc.stdout
    academy.wait_solved(LAB, 30)

    def replay():
        blocked = run_solution(LAB)
        assert blocked.returncode == 1, blocked.stdout
        assert "CreateRule was refused: The ReplyTo address must be" in blocked.stdout
        assert create("urn:nexaops:notify:ops-oncall&#10;whoami").status_code == 500

    def still_works():
        again = create("urn:nexaops:notify:platform-team")
        assert again.status_code == 200 and "<notifyAddress>urn:nexaops:notify:platform-team<" in again.text
        rule_id = re.search(r"<ruleId>(AR-\d+)</ruleId>", again.text).group(1)
        assert "<delivered>true</delivered>" in soap("TestRule", f"<t:TestRule><ruleId>{rule_id}</ruleId>"
                                                                 "</t:TestRule>").text

    secure_then_restore(academy, LAB, replay, still_works=still_works)
