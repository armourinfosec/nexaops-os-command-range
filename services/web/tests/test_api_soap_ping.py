"""Lab 23 service: AgentDiagnostics.PingHost forwards hostName and count to legacy-agent-01."""
from defusedxml import ElementTree as ET

from nexaops.apikeys import api_key_for

NS = "urn:nexaops:agent:diagnostics:v1"
SOAP11 = "http://schemas.xmlsoap.org/soap/envelope/"
WSSE = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd"


def envelope(body: str, password: str, user: str = "marcus.chen") -> str:
    return (f'<soapenv:Envelope xmlns:soapenv="{SOAP11}" xmlns:t="{NS}"><soapenv:Header>'
            f'<wsse:Security xmlns:wsse="{WSSE}"><wsse:UsernameToken><wsse:Username>{user}</wsse:Username>'
            f'<wsse:Password Type="PasswordText">{password}</wsse:Password></wsse:UsernameToken></wsse:Security>'
            f"</soapenv:Header><soapenv:Body>{body}</soapenv:Body></soapenv:Envelope>")


def post(app, body, password):
    return app.test_client().post("/soap/AgentDiagnostics", data=envelope(body, password),
                                  content_type="text/xml; charset=utf-8", headers={"SOAPAction": f'"{NS}/PingHost"'})


def test_wsdl_is_served_and_describes_ping_host(app):
    response = app.test_client().get("/soap/AgentDiagnostics?wsdl")
    assert response.status_code == 200 and response.mimetype == "text/xml"
    root = ET.fromstring(response.get_data())
    assert root.get("targetNamespace") == NS
    text = response.get_data(as_text=True)
    assert 'soapAction="urn:nexaops:agent:diagnostics:v1/PingHost"' in text
    assert 'location="http://localhost/soap/AgentDiagnostics"' in text and "{address}" not in text


def test_ping_host_forwards_the_elements(app, agents):
    with app.app_context():
        key = api_key_for("marcus.chen")
    agents.responses[("soapping", "soap.ping")] = {"hostName": "x", "reachable": True, "exitCode": 0,
                                                    "durationMs": 1004, "probe": "legacy-agent-01",
                                                    "output": ["PING ok", "svc-agent"]}
    response = post(app, "<t:PingHost><hostName>127.0.0.1&#x3b;whoami</hostName><count>1</count></t:PingHost>", key)
    text = response.get_data(as_text=True)
    assert response.status_code == 200, text
    assert "<tns:PingHostResponse" in text and "<reachable>true</reachable>" in text
    assert "<output><item>PING ok</item><item>svc-agent</item></output>" in text
    call = agents.last("soap.ping")
    assert call["agent"] == "soapping" and call["user"] == "marcus.chen"
    assert call["params"] == {"hostName": "127.0.0.1;whoami", "count": "1"}


def test_ping_host_needs_a_key_and_a_host(app, agents):
    with app.app_context():
        key = api_key_for("marcus.chen")
    denied = post(app, "<t:PingHost><hostName>db-01</hostName></t:PingHost>", "nxo_live_wrong")
    assert denied.status_code == 500 and "Authentication failed" in denied.get_data(as_text=True)
    missing = post(app, "<t:PingHost><count>1</count></t:PingHost>", key)
    assert "<faultcode>soap:Client</faultcode>" in missing.get_data(as_text=True)
    assert "hostName is required." in missing.get_data(as_text=True)
    assert agents.last("soap.ping") is None


def test_worker_rejection_is_a_client_fault(app, agents):
    from nexaops.agents import AgentError

    with app.app_context():
        key = api_key_for("marcus.chen")
    agents.errors[("soapping", "soap.ping")] = AgentError("hostName must be a host name or IP address.", "rejected")
    fault = post(app, "<t:PingHost><hostName>bad;x</hostName></t:PingHost>", key).get_data(as_text=True)
    assert "<faultcode>soap:Client</faultcode>" in fault
    assert "<faultstring>hostName must be a host name or IP address.</faultstring>" in fault
