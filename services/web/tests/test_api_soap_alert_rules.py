"""Lab 48 service: /soap/AlertRules stores the WS-Addressing ReplyTo address of CreateRule (alerts-agent-01)."""
from nexaops.apikeys import api_key_for

NS = "urn:nexaops:agent:alertrules:v1"
WSSE = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd"
WSA = "http://www.w3.org/2005/08/addressing"
CREATE = ("<t:CreateRule><name>Disk on web-03</name><metric>disk_used_percent</metric><threshold>90</threshold>"
          "</t:CreateRule>")


def call(app, body, operation, header=""):
    with app.app_context():
        key = api_key_for("marcus.chen")
    envelope = (f'<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" xmlns:t="{NS}" '
                f'xmlns:wsse="{WSSE}" xmlns:wsa="{WSA}"><soapenv:Header><wsse:Security><wsse:UsernameToken>'
                f"<wsse:Username>marcus.chen</wsse:Username><wsse:Password>{key}</wsse:Password>"
                f"</wsse:UsernameToken></wsse:Security>{header}</soapenv:Header><soapenv:Body>{body}</soapenv:Body>"
                f"</soapenv:Envelope>")
    return app.test_client().post("/soap/AlertRules", data=envelope, content_type="text/xml",
                                  headers={"SOAPAction": f'"{NS}/{operation}"'})


def reply_to(address):
    return f"<wsa:ReplyTo><wsa:Address>{address}</wsa:Address></wsa:ReplyTo>"


def test_create_rule_forwards_the_reply_to_address(app, agents):
    agents.responses[("soapalerts", "rules.create")] = {
        "ruleId": "AR-104", "name": "Disk on web-03", "metric": "disk_used_percent", "threshold": 90,
        "notifyAddress": "urn:nexaops:notify:storage", "createdBy": "marcus.chen"}
    response = call(app, CREATE, "CreateRule", reply_to(" urn:nexaops:notify:storage "))
    text = response.get_data(as_text=True)
    assert response.status_code == 200, text
    assert "<rule><ruleId>AR-104</ruleId>" in text and "<notifyAddress>urn:nexaops:notify:storage<" in text
    sent = agents.last("rules.create")
    assert sent["agent"] == "soapalerts" and sent["user"] == "marcus.chen"
    assert sent["params"] == {"name": "Disk on web-03", "metric": "disk_used_percent", "threshold": "90",
                              "replyTo": "urn:nexaops:notify:storage"}


def test_line_breaks_inside_the_address_are_kept(app, agents):
    call(app, CREATE, "CreateRule", reply_to("urn:nexaops:notify:ops-oncall&#10;whoami"))
    assert agents.last("rules.create")["params"]["replyTo"] == "urn:nexaops:notify:ops-oncall\nwhoami"


def test_no_header_or_anonymous_means_the_default(app, agents):
    call(app, CREATE, "CreateRule")
    assert agents.last("rules.create")["params"]["replyTo"] == ""
    call(app, CREATE, "CreateRule", reply_to(f"{WSA}/anonymous"))
    assert agents.last("rules.create")["params"]["replyTo"] == ""
    # A ReplyTo in another namespace is not WS-Addressing.
    call(app, CREATE, "CreateRule", '<x:ReplyTo xmlns:x="urn:other"><x:Address>urn:a</x:Address></x:ReplyTo>')
    assert agents.last("rules.create")["params"]["replyTo"] == ""


def test_the_body_is_strictly_typed(app, agents):
    bad = {
        "<name>a;b</name><metric>cpu_percent</metric><threshold>1</threshold>": "name is not valid.",
        "<name>CPU</name><metric>uptime</metric><threshold>1</threshold>": "metric must be one of",
        "<name>CPU</name><metric>cpu_percent</metric><threshold>1;id</threshold>": "threshold is not valid.",
        "<name>CPU</name><metric>cpu_percent</metric><threshold>-5</threshold>": "threshold must be between",
        "<metric>cpu_percent</metric><threshold>1</threshold>": "name is required.",
    }
    for fields, message in bad.items():
        text = call(app, f"<t:CreateRule>{fields}</t:CreateRule>", "CreateRule").get_data(as_text=True)
        assert "<faultcode>soap:Client</faultcode>" in text and message in text, text
    assert agents.last("rules.create") is None


def test_test_rule_and_list(app, agents):
    agents.responses[("soapalerts", "rules.test")] = {
        "ruleId": "AR-101", "notifyAddress": "urn:nexaops:notify:ops-oncall", "delivered": True, "exitCode": 0,
        "output": ["nxo-notify: delivered to urn:nexaops:notify:ops-oncall (on-call routing)"],
        "agent": "alerts-agent-01"}
    text = call(app, "<t:TestRule><ruleId>AR-101</ruleId></t:TestRule>", "TestRule").get_data(as_text=True)
    assert "<delivered>true</delivered>" in text and "<output><item>nxo-notify: delivered to" in text
    assert agents.last("rules.test")["params"] == {"ruleId": "AR-101"}
    bad = call(app, "<t:TestRule><ruleId>AR-1;id</ruleId></t:TestRule>", "TestRule").get_data(as_text=True)
    assert "ruleId is not valid." in bad
    agents.responses[("soapalerts", "rules.list")] = {"rules": [{"ruleId": "AR-101", "name": "Disk"}]}
    assert "<rules><item><ruleId>AR-101</ruleId>" in call(app, "<t:ListRules/>", "ListRules").get_data(as_text=True)


def test_worker_refusal_is_a_client_fault(app, agents):
    from nexaops.agents import AgentError

    agents.errors[("soapalerts", "rules.create")] = AgentError("The ReplyTo address may not contain spaces.",
                                                               "rejected")
    text = call(app, CREATE, "CreateRule", reply_to("urn:a b")).get_data(as_text=True)
    assert "<faultcode>soap:Client</faultcode>" in text and "may not contain spaces" in text


def test_wsdl_declares_the_reply_to_header(app):
    wsdl = app.test_client().get("/soap/AlertRules?wsdl").get_data(as_text=True)
    assert '<wsdl:part name="ReplyTo" element="wsa:ReplyTo"/>' in wsdl
    assert '<soap:header message="tns:AddressingHeader" part="ReplyTo" use="literal"/>' in wsdl
    assert 'soapAction="urn:nexaops:agent:alertrules:v1/TestRule"' in wsdl
    lowered = wsdl.lower()
    assert not any(word in lowered for word in ("inject", "vulnerab", "payload", "exploit", "hint", "cwe"))
