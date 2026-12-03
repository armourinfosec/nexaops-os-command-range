"""Lab 26 service: /soap/AgentStatus forwards the UsernameToken's wsu:Created to auth-agent-01 and answers only
when the worker calls the token fresh."""
from nexaops.apikeys import api_key_for

NS = "urn:nexaops:agent:status:v1"
WSSE = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd"
WSU = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd"
AGENT = {"name": "fra1-mon-01", "site": "FRA1", "state": "healthy", "last_heartbeat": "2026-12-03T08:00:00Z"}


def call(app, body, created="2026-12-03T08:00:00Z", password=None, operation="GetAgentStatus"):
    with app.app_context():
        key = password or api_key_for("marcus.chen")
    stamp = f"<wsu:Created>{created}</wsu:Created>" if created is not None else ""
    envelope = (f'<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" xmlns:t="{NS}" '
                f'xmlns:wsse="{WSSE}" xmlns:wsu="{WSU}"><soapenv:Header><wsse:Security><wsse:UsernameToken>'
                f"<wsse:Username>marcus.chen</wsse:Username><wsse:Password>{key}</wsse:Password>{stamp}"
                f"</wsse:UsernameToken></wsse:Security></soapenv:Header><soapenv:Body>{body}</soapenv:Body>"
                f"</soapenv:Envelope>")
    return app.test_client().post("/soap/AgentStatus", data=envelope, content_type="text/xml; charset=utf-8",
                                  headers={"SOAPAction": f'"{NS}/{operation}"'})


def test_created_reaches_the_worker_and_the_status_comes_back(app, agents):
    agents.responses[("soapauth", "status.get")] = {"token": "fresh", "agent": AGENT}
    payload = "$(sleep 5)2026-12-03T08:00:00Z"
    response = call(app, "<t:GetAgentStatus><agentName>fra1-mon-01</agentName></t:GetAgentStatus>", payload)
    text = response.get_data(as_text=True)
    assert response.status_code == 200, text
    assert "<agent><name>fra1-mon-01</name>" in text and "<state>healthy</state>" in text
    sent = agents.last("status.get")
    assert sent["agent"] == "soapauth" and sent["user"] == "marcus.chen"
    assert sent["params"] == {"agentName": "fra1-mon-01", "created": payload}


def test_list_agents(app, agents):
    agents.responses[("soapauth", "status.list")] = {"token": "fresh", "agents": [AGENT], "count": 1}
    text = call(app, "<t:ListAgents/>", operation="ListAgents").get_data(as_text=True)
    assert "<agents><item><name>fra1-mon-01</name>" in text and "<count>1</count>" in text
    assert agents.last("status.list")["params"] == {"created": "2026-12-03T08:00:00Z"}


def test_expired_missing_or_refused_tokens_fault(app, agents):
    from nexaops.agents import AgentError

    agents.responses[("soapauth", "status.get")] = {"token": "expired"}
    body = "<t:GetAgentStatus><agentName>fra1-mon-01</agentName></t:GetAgentStatus>"
    expired = call(app, body).get_data(as_text=True)
    assert "<faultcode>soap:Client</faultcode>" in expired and "The security token has expired" in expired
    missing = call(app, body, created=None)
    assert missing.status_code == 500 and "must carry a wsu:Created" in missing.get_data(as_text=True)
    assert agents.last("status.get")["params"]["created"] == "2026-12-03T08:00:00Z"   # missing: never forwarded
    agents.errors[("soapauth", "status.get")] = AgentError(
        "wsu:Created must be a UTC timestamp such as 2026-12-03T08:00:00Z.", "rejected")
    refused = call(app, body, created="next friday").get_data(as_text=True)
    assert "<faultcode>soap:Client</faultcode>" in refused and "must be a UTC timestamp" in refused
    assert "Authentication failed" in call(app, body, password="nxo_live_" + "0" * 32).get_data(as_text=True)


def test_wsdl_documents_the_token(app):
    wsdl = app.test_client().get("/soap/AgentStatus?wsdl").get_data(as_text=True)
    assert 'soapAction="urn:nexaops:agent:status:v1/GetAgentStatus"' in wsdl
    assert "wsu:Created" in wsdl and 'element="wsse:Security"' in wsdl
    assert 'location="http://localhost/soap/AgentStatus"' in wsdl
