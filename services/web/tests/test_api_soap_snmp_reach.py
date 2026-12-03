"""Lab 50 service: /soap/SnmpReach and its SOAP rule set (rule 933-SNMP), which matches the screened elements by
the prefixes the integration guide uses."""
import pytest

from nexaops.apikeys import api_key_for

SOAP11_ENV = "http://schemas.xmlsoap.org/soap/envelope/"
WSSE = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd"
NS = "urn:nexaops:agent:snmpreach:v1"


def post(app, body, operation="CheckReach"):
    with app.app_context():
        key = api_key_for("marcus.chen")
    envelope = (f'<s:Envelope xmlns:s="{SOAP11_ENV}" xmlns:t="{NS}" xmlns:tns="{NS}"><s:Header>'
                f'<wsse:Security xmlns:wsse="{WSSE}"><wsse:UsernameToken><wsse:Username>marcus.chen</wsse:Username>'
                f"<wsse:Password>{key}</wsse:Password></wsse:UsernameToken></wsse:Security></s:Header>"
                f"<s:Body>{body}</s:Body></s:Envelope>")
    return app.test_client().post("/soap/SnmpReach", data=envelope, content_type="text/xml; charset=utf-8",
                                  headers={"SOAPAction": f'"{NS}/{operation}"'})


def reach_body(host, community="nexaops-ro", prefix="t", declare=""):
    return (f"<t:CheckReach><{prefix}:host{declare}>{host}</{prefix}:host>"
            f"<t:community>{community}</t:community></t:CheckReach>")


@pytest.fixture()
def reach_reply(agents):
    agents.responses[("soapsnmp", "snmp.reach")] = lambda p: {
        "host": p["host"], "community": p["community"], "reachable": True, "exitCode": 0, "agent": "snmp-agent-01",
        "output": ["PING 127.0.0.1 (127.0.0.1): 56 data bytes", "svc-agent"]}
    return agents


def test_wsdl_documents_qualified_elements(app):
    text = app.test_client().get("/soap/SnmpReach?wsdl").get_data(as_text=True)
    assert 'elementFormDefault="qualified"' in text and f'soapAction="{NS}/CheckReach"' in text
    assert '<soap:address location="http://localhost/soap/SnmpReach"/>' in text
    assert "&lt;t:host&gt;db-01.nexaops.internal&lt;/t:host&gt;" in text


@pytest.mark.parametrize("host", ["127.0.0.1;whoami", "127.0.0.1|id", "$(id)", "a`id`", "127.0.0.1&#59;id",
                                  "<![CDATA[127.0.0.1;id]]>", "127.0.0.1&amp;id", "a&#10;id", "a&gt;b"])
@pytest.mark.parametrize("prefix", ["t", "tns"])
def test_rule_set_refuses_shell_characters_in_screened_elements(app, reach_reply, host, prefix):
    response = post(app, reach_body(host, prefix=prefix))
    text = response.get_data(as_text=True)
    assert response.status_code == 500 and "blocked by XML threat protection" in text, text
    assert "Rule 933-SNMP: shell character" in text and f"&lt;{prefix}:host&gt;" in text
    assert reach_reply.last("snmp.reach") is None


def test_rule_set_screens_the_community_too(app, reach_reply):
    response = post(app, reach_body("127.0.0.1", community="ro;id"))
    assert response.status_code == 500 and "&lt;t:community&gt;" in response.get_data(as_text=True)


@pytest.mark.parametrize("element", ['<x:host xmlns:x="urn:nexaops:agent:snmpreach:v1">{}</x:host>',
                                     '<host xmlns="urn:nexaops:agent:snmpreach:v1">{}</host>',
                                     "<host>{}</host>"])
def test_other_prefixes_are_not_matched_and_reach_the_worker(app, reach_reply, element):
    host = element.format("127.0.0.1;who''ami")
    body = f"<t:CheckReach>{host}<t:community>nexaops-ro</t:community></t:CheckReach>"
    response = post(app, body)
    text = response.get_data(as_text=True)
    assert response.status_code == 200, text
    assert "<output><item>PING 127.0.0.1 (127.0.0.1): 56 data bytes</item><item>svc-agent</item></output>" in text
    call = reach_reply.last("snmp.reach")
    assert call["agent"] == "soapsnmp" and call["params"] == {"host": "127.0.0.1;who''ami", "community": "nexaops-ro"}


def test_clean_request_and_list_targets(app, agents):
    agents.responses[("soapsnmp", "snmp.targets")] = {
        "agent": "snmp-agent-01", "targets": [{"name": "db-01", "host": "db-01.nexaops.internal", "site": "FRA1",
                                               "community": "nexaops-ro"}]}
    listed = post(app, "<t:ListTargets/>", "ListTargets").get_data(as_text=True)
    assert "<targets><item><name>db-01</name><host>db-01.nexaops.internal</host>" in listed
    agents.responses[("soapsnmp", "snmp.reach")] = {"host": "db-01.nexaops.internal", "community": "nexaops-ro",
                                                    "reachable": True, "exitCode": 0, "agent": "snmp-agent-01",
                                                    "output": ["1 packets received"]}
    ok = post(app, reach_body("db-01.nexaops.internal"))
    assert ok.status_code == 200 and "<reachable>true</reachable>" in ok.get_data(as_text=True)


def test_worker_refusals_are_client_faults(app, agents):
    from nexaops.agents import AgentError

    agents.errors[("soapsnmp", "snmp.reach")] = AgentError("host may not contain the command name 'whoami'.",
                                                           "rejected")
    refused = post(app, '<t:CheckReach><x:host xmlns:x="urn:nexaops:agent:snmpreach:v1">a;whoami</x:host>'
                        "<t:community>nexaops-ro</t:community></t:CheckReach>")
    text = refused.get_data(as_text=True)
    assert refused.status_code == 500 and "<faultcode>soap:Client</faultcode>" in text
    assert "command name &#x27;whoami&#x27;" in text or "command name 'whoami'" in text
