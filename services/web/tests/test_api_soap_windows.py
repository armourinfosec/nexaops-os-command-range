"""Lab 29 service: /soap/WindowsAgent speaks SOAP 1.2 only and forwards serviceName to win-agent-02."""
from nexaops.apikeys import api_key_for

SOAP11_ENV = "http://schemas.xmlsoap.org/soap/envelope/"
SOAP12_ENV = "http://www.w3.org/2003/05/soap-envelope"
WSSE = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd"
NS = "urn:nexaops:agent:windows:v1"
SOAP12_TYPE = f'application/soap+xml; charset=utf-8; action="{NS}/GetServiceStatus"'


def envelope(app, body, env=SOAP12_ENV):
    with app.app_context():
        key = api_key_for("marcus.chen")
    return (f'<s:Envelope xmlns:s="{env}" xmlns:w="{NS}"><s:Header><wsse:Security xmlns:wsse="{WSSE}">'
            f"<wsse:UsernameToken><wsse:Username>marcus.chen</wsse:Username><wsse:Password>{key}</wsse:Password>"
            f"</wsse:UsernameToken></wsse:Security></s:Header><s:Body>{body}</s:Body></s:Envelope>")


def status_body(name):
    return f"<w:GetServiceStatus><w:serviceName>{name}</w:serviceName></w:GetServiceStatus>"


def test_wsdl_has_a_soap12_binding(app):
    text = app.test_client().get("/soap/WindowsAgent?wsdl").get_data(as_text=True)
    assert 'xmlns:soap12="http://schemas.xmlsoap.org/wsdl/soap12/"' in text
    assert '<soap12:address location="http://localhost/soap/WindowsAgent"/>' in text
    assert 'soapAction="urn:nexaops:agent:windows:v1/GetServiceStatus"' in text


def test_soap11_gets_a_version_mismatch(app, agents):
    response = app.test_client().post("/soap/WindowsAgent", data=envelope(app, status_body("EventLog"), SOAP11_ENV),
                                      content_type="text/xml; charset=utf-8",
                                      headers={"SOAPAction": f'"{NS}/GetServiceStatus"'})
    text = response.get_data(as_text=True)
    assert response.status_code == 500 and "<faultcode>soap:VersionMismatch</faultcode>" in text
    assert "WindowsAgent accepts SOAP 1.2 only." in text
    assert agents.last("services.status") is None


def test_soap12_forwards_the_service_name(app, agents):
    agents.responses[("soapwin", "services.status")] = {
        "serviceName": "EventLog & echo %NEXAOPS_SITE_TOKEN%", "state": "RUNNING", "exitCode": 0,
        "agent": "win-agent-02", "output": ["SERVICE_NAME: EventLog", "STATE : 4 RUNNING", "nst-0123"]}
    response = app.test_client().post("/soap/WindowsAgent",
                                      data=envelope(app, status_body("EventLog &amp; echo %NEXAOPS_SITE_TOKEN%")),
                                      content_type=SOAP12_TYPE)
    text = response.get_data(as_text=True)
    assert response.status_code == 200 and response.mimetype == "application/soap+xml", text
    assert "<state>RUNNING</state>" in text and "<output><item>SERVICE_NAME: EventLog</item>" in text
    call = agents.last("services.status")
    assert call["agent"] == "soapwin" and call["user"] == "marcus.chen"
    assert call["params"] == {"serviceName": "EventLog & echo %NEXAOPS_SITE_TOKEN%"}


def test_not_deployed_agent_is_a_receiver_fault(app, agents):
    agents.urls["soapwin"] = ""
    response = app.test_client().post("/soap/WindowsAgent", data=envelope(app, status_body("EventLog")),
                                      content_type=SOAP12_TYPE)
    text = response.get_data(as_text=True)
    assert response.status_code == 500 and "<soap:Value>soap:Receiver</soap:Value>" in text
    assert "not available" in text
