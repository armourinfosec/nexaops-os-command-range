"""Lab 28 service: /soap/AgentBundles forwards RestoreBundle's options array to bundle-agent-01 as a list."""
from nexaops.apikeys import api_key_for

NS = "urn:nexaops:agent:bundles:v1"
WSSE = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd"


def call(app, body, operation):
    with app.app_context():
        key = api_key_for("marcus.chen")
    envelope = (f'<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" xmlns:t="{NS}" '
                f'xmlns:wsse="{WSSE}"><soapenv:Header><wsse:Security><wsse:UsernameToken>'
                f"<wsse:Username>marcus.chen</wsse:Username><wsse:Password>{key}</wsse:Password>"
                f"</wsse:UsernameToken></wsse:Security></soapenv:Header><soapenv:Body>{body}</soapenv:Body>"
                f"</soapenv:Envelope>")
    return app.test_client().post("/soap/AgentBundles", data=envelope, content_type="text/xml",
                                  headers={"SOAPAction": f'"{NS}/{operation}"'})


def test_options_array_reaches_the_worker_as_a_list(app, agents):
    agents.responses[("soapbundle", "bundles.restore")] = {
        "bundle": "fra1-mon-01-config.tar", "restored_to": "/srv/agent/restore/fra1-mon-01-config",
        "files": [], "exit_code": 0, "output": ["uid=10001(svc-agent) gid=10001(svc-agent) groups=10001(svc-agent)"]}
    response = call(app, "<t:RestoreBundle><bundleName>fra1-mon-01-config.tar</bundleName><options>"
                         "<item>--strip-components=1</item><item>--to-command=id</item></options></t:RestoreBundle>",
                    "RestoreBundle")
    text = response.get_data(as_text=True)
    assert response.status_code == 200, text
    assert "<output><item>uid=10001(svc-agent)" in text and "<exitCode>0</exitCode>" in text
    sent = agents.last("bundles.restore")
    assert sent["agent"] == "soapbundle" and sent["user"] == "marcus.chen"
    assert sent["params"] == {"bundleName": "fra1-mon-01-config.tar",
                              "options": ["--strip-components=1", "--to-command=id"]}


def test_no_options_and_list(app, agents):
    agents.responses[("soapbundle", "bundles.list")] = {"bundles": [{"name": "plugins-2026.11.tar", "files": 2}]}
    assert "<bundles><item><name>plugins-2026.11.tar</name>" in call(app, "<t:ListBundles/>", "ListBundles").get_data(
        as_text=True)
    call(app, "<t:RestoreBundle><bundleName>plugins-2026.11.tar</bundleName></t:RestoreBundle>", "RestoreBundle")
    assert agents.last("bundles.restore")["params"] == {"bundleName": "plugins-2026.11.tar", "options": []}
    missing = call(app, "<t:RestoreBundle/>", "RestoreBundle").get_data(as_text=True)
    assert "bundleName is required." in missing


def test_worker_refusal_is_a_client_fault(app, agents):
    from nexaops.agents import AgentError

    agents.errors[("soapbundle", "bundles.restore")] = AgentError("Unsupported option '--to-command=id'.", "rejected")
    text = call(app, "<t:RestoreBundle><bundleName>fra1-mon-01-config.tar</bundleName><options><item>--to-command=id"
                     "</item></options></t:RestoreBundle>", "RestoreBundle").get_data(as_text=True)
    assert "<faultcode>soap:Client</faultcode>" in text and "Unsupported option" in text


def test_wsdl_declares_the_array(app):
    wsdl = app.test_client().get("/soap/AgentBundles?wsdl").get_data(as_text=True)
    assert '<xsd:complexType name="ArrayOfString">' in wsdl and 'type="tns:ArrayOfString"' in wsdl
    assert 'soapAction="urn:nexaops:agent:bundles:v1/RestoreBundle"' in wsdl
