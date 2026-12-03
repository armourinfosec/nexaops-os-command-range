"""Lab 29 service: /soap/ServiceHealth speaks SOAP 1.2 only and forwards CheckRestarts to health-agent-01."""
from nexaops.apikeys import api_key_for

SOAP11_ENV = "http://schemas.xmlsoap.org/soap/envelope/"
SOAP12_ENV = "http://www.w3.org/2003/05/soap-envelope"
WSSE = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd"
NS = "urn:nexaops:agent:health:v1"


def soap12_type(operation):
    return f'application/soap+xml; charset=utf-8; action="{NS}/{operation}"'


def envelope(app, body, env=SOAP12_ENV):
    with app.app_context():
        key = api_key_for("marcus.chen")
    return (f'<s:Envelope xmlns:s="{env}" xmlns:h="{NS}"><s:Header><wsse:Security xmlns:wsse="{WSSE}">'
            f"<wsse:UsernameToken><wsse:Username>marcus.chen</wsse:Username><wsse:Password>{key}</wsse:Password>"
            f"</wsse:UsernameToken></wsse:Security></s:Header><s:Body>{body}</s:Body></s:Envelope>")


def check_body(service, limit):
    return (f"<h:CheckRestarts><serviceName>{service}</serviceName><maxRestarts>{limit}</maxRestarts>"
            f"</h:CheckRestarts>")


def test_wsdl_has_a_soap12_binding(app):
    text = app.test_client().get("/soap/ServiceHealth?wsdl").get_data(as_text=True)
    assert 'xmlns:soap12="http://schemas.xmlsoap.org/wsdl/soap12/"' in text
    assert '<soap12:address location="http://localhost/soap/ServiceHealth"/>' in text
    assert f'soapAction="{NS}/CheckRestarts"' in text and '<xsd:element name="maxRestarts" type="xsd:int">' in text


def test_soap11_gets_a_version_mismatch(app, agents):
    response = app.test_client().post("/soap/ServiceHealth", data=envelope(app, check_body("nginx", 3), SOAP11_ENV),
                                      content_type="text/xml; charset=utf-8",
                                      headers={"SOAPAction": f'"{NS}/CheckRestarts"'})
    text = response.get_data(as_text=True)
    assert response.status_code == 500 and "<faultcode>soap:VersionMismatch</faultcode>" in text
    assert "ServiceHealth accepts SOAP 1.2 only." in text
    assert agents.last("health.restarts") is None


def test_soap12_forwards_the_threshold_as_sent(app, agents):
    agents.responses[("soaphealth", "health.restarts")] = {
        "serviceName": "rabbitmq-server", "status": "ALERT", "restarts": 4, "maxRestarts": "x[$(whoami)]",
        "exitCode": 2, "agent": "health-agent-01",
        "output": ["ALERT rabbitmq-server: 4 restarts in the last hour (allowed: x[$(whoami)])"]}
    response = app.test_client().post("/soap/ServiceHealth",
                                      data=envelope(app, check_body("rabbitmq-server", "x[$(whoami)]")),
                                      content_type=soap12_type("CheckRestarts"))
    text = response.get_data(as_text=True)
    assert response.status_code == 200 and response.mimetype == "application/soap+xml", text
    assert "<status>ALERT</status>" in text and "<restarts>4</restarts>" in text
    assert "<output><item>ALERT rabbitmq-server: 4 restarts" in text
    call = agents.last("health.restarts")
    assert call["agent"] == "soaphealth" and call["user"] == "marcus.chen"
    assert call["params"] == {"serviceName": "rabbitmq-server", "maxRestarts": "x[$(whoami)]"}


def test_list_watched_services(app, agents):
    agents.responses[("soaphealth", "health.services")] = {
        "agent": "health-agent-01", "services": [{"name": "nginx", "restarts": 1}, {"name": "postgresql", "restarts": 0}]}
    response = app.test_client().post("/soap/ServiceHealth",
                                      data=envelope(app, "<h:ListWatchedServices/>"),
                                      content_type=soap12_type("ListWatchedServices"))
    text = response.get_data(as_text=True)
    assert response.status_code == 200, text
    assert "<services><item><name>nginx</name><restarts>1</restarts></item>" in text


def test_missing_threshold_and_worker_refusals_are_client_faults(app, agents):
    from nexaops.agents import AgentError

    client = app.test_client()
    missing = client.post("/soap/ServiceHealth", data=envelope(app, check_body("nginx", "")),
                          content_type=soap12_type("CheckRestarts"))
    assert missing.status_code == 500 and "maxRestarts is required." in missing.get_data(as_text=True)
    agents.errors[("soaphealth", "health.restarts")] = AgentError(
        "maxRestarts must be a whole number from 0 to 9999.", "rejected")
    refused = client.post("/soap/ServiceHealth", data=envelope(app, check_body("nginx", "x[$(whoami)]")),
                          content_type=soap12_type("CheckRestarts"))
    text = refused.get_data(as_text=True)
    assert refused.status_code == 500 and "<soap:Value>soap:Sender</soap:Value>" in text
    assert "maxRestarts must be a whole number from 0 to 9999." in text
