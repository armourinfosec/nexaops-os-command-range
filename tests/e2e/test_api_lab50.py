"""Lab 50 soap-snmp-reach-prefix-rules, end to end through the NexaOps port (the gateway).

Checks the rule set (a separator in <t:host> is refused, CDATA and character references too) and that the same
element under another namespace prefix reaches the SNMP agent, runs the walkthrough's solution script and waits
for the solve. Then runs the script against the secure build, where it must fail without solving, checks that a
plain reach check still works, and leaves the lab reset in vulnerable mode.
"""
from __future__ import annotations

import re

from conftest import run_solution, secure_then_restore

LAB = "soap-snmp-reach-prefix-rules"
NS = "urn:nexaops:agent:snmpreach:v1"


def check(api, host_element: str):
    return api.soap("SnmpReach", NS, f"<t:CheckReach>{host_element}<t:community>nexaops-ro</t:community>"
                                     "</t:CheckReach>", action=f"{NS}/CheckReach")


def test_lab50_soap_snmp_reach_prefix_rules(api, academy):
    academy.fresh(LAB)
    state = academy.status(LAB)
    assert state["deployed"] is True and state["agent_online"] is True

    targets = api.soap("SnmpReach", NS, "<t:ListTargets/>", action=f"{NS}/ListTargets")
    assert targets.status_code == 200 and "<host>db-01.nexaops.internal</host>" in targets.text, targets.text
    plain = check(api, "<t:host>db-01.nexaops.internal</t:host>")
    assert plain.status_code == 200 and "<reachable>true</reachable>" in plain.text, plain.text
    for host in ("<t:host>127.0.0.1;id</t:host>", "<t:host>127.0.0.1&#59;id</t:host>",
                 "<t:host><![CDATA[127.0.0.1;id]]></t:host>", f'<tns:host xmlns:tns="{NS}">a|id</tns:host>'):
        refused = check(api, host)
        assert refused.status_code == 500 and "Rule 933-SNMP" in refused.text, refused.text
    words = check(api, f'<x:host xmlns:x="{NS}">127.0.0.1;whoami</x:host>')
    assert words.status_code == 500 and "command name" in words.text, words.text
    assert not academy.status(LAB)["agent_solved"]

    proc = run_solution(LAB)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert re.search(r"whoami on snmp-agent-01: svc-agent", proc.stdout), proc.stdout
    academy.wait_solved(LAB, 30)

    def replay():
        blocked = run_solution(LAB)
        assert blocked.returncode != 0 and "host must be a device host name or IP address." in blocked.stdout, \
            blocked.stdout
        assert "svc-agent" not in blocked.stdout

    def still_works():
        ok = check(api, f'<x:host xmlns:x="{NS}">mon-01.nexaops.internal</x:host>')
        assert ok.status_code == 200 and "<reachable>true</reachable>" in ok.text, ok.text

    secure_then_restore(academy, LAB, replay, still_works=still_works)
