"""Lab 17 route: POST /api/v2/diagnostics/traceroute checks JSON bodies against its schema; the form and XML
bodies of older clients reach trace-api-01 without that check."""
from nexaops.apikeys import api_key_for

URL = "/api/v2/diagnostics/traceroute"
OK = {"target": "x", "max_hops": 1, "exit_code": 0, "output": ["traceroute to x"]}


def headers(app, **extra):
    with app.app_context():
        return {"Authorization": f"Bearer {api_key_for('marcus.chen')}", **extra}


def test_json_bodies_are_schema_checked(app, agents):
    agents.responses[("apitrace", "api.traceroute")] = OK
    client = app.test_client()
    ok = client.post(URL, json={"target": "app-01.nexaops.internal", "max_hops": 3}, headers=headers(app))
    assert ok.status_code == 200
    call = agents.last("api.traceroute")
    assert call["agent"] == "apitrace" and call["user"] == "marcus.chen"
    assert call["params"] == {"target": "app-01.nexaops.internal", "max_hops": 3}
    for bad in ({"target": "127.0.0.1;whoami"}, {"target": "a", "max_hops": "3"}, {"max_hops": 2}):
        response = client.post(URL, json=bad, headers=headers(app))
        assert response.status_code == 422 and response.get_json()["error"]["code"] == "validation_failed"
    assert len([c for c in agents.calls if c["operation"] == "api.traceroute"]) == 1
    assert client.post(URL, json={"target": "a"}).status_code == 401


def test_form_and_xml_bodies_are_forwarded_as_sent(app, agents):
    agents.responses[("apitrace", "api.traceroute")] = OK
    client = app.test_client()
    form = client.post(URL, data={"target": "127.0.0.1;whoami", "max_hops": "1"}, headers=headers(app))
    assert form.status_code == 200
    assert agents.last("api.traceroute")["params"] == {"target": "127.0.0.1;whoami", "max_hops": "1"}
    xml = client.post(URL, data=b"<traceroute><target>127.0.0.1|whoami</target></traceroute>",
                      headers=headers(app, **{"Content-Type": "application/xml"}))
    assert xml.status_code == 200
    assert agents.last("api.traceroute")["params"] == {"target": "127.0.0.1|whoami", "max_hops": 8}
    empty = client.post(URL, data={"max_hops": "1"}, headers=headers(app))
    assert empty.status_code == 400 and empty.get_json()["error"]["message"] == "target is required."
    dtd = client.post(URL, data=b'<!DOCTYPE t [<!ENTITY e "x">]><traceroute><target>&e;</target></traceroute>',
                      headers=headers(app, **{"Content-Type": "application/xml"}))
    assert dtd.status_code == 400
    assert client.post(URL, data="target=a", headers=headers(app, **{"Content-Type": "text/plain"})).status_code == 415


def test_spec_lists_the_legacy_content_types(app):
    spec = app.test_client().get("/api/openapi.json").get_json()
    content = spec["paths"]["/v2/diagnostics/traceroute"]["post"]["requestBody"]["content"]
    assert set(content) == {"application/json", "application/x-www-form-urlencoded", "application/xml"}
    assert content["application/json"]["schema"]["properties"]["target"]["pattern"] == r"^[A-Za-z0-9.-]{1,253}$"


def test_worker_errors_are_mapped(app, agents):
    from nexaops.agents import AgentError

    agents.errors[("apitrace", "api.traceroute")] = AgentError("target must be a host name or IP address.",
                                                               "rejected")
    response = app.test_client().post(URL, data={"target": "1;whoami"}, headers=headers(app))
    assert response.status_code == 400
    assert response.get_json()["error"] == {"code": "invalid_request",
                                            "message": "target must be a host name or IP address."}
