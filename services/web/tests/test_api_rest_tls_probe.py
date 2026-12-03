"""Lab 39 route: POST /api/v2/network/tls-probe — the edge rule set checks the raw host, then NexaOps normalises it
(NFKC, lower case) and forwards the normalised value to tls-api-01."""
import pytest

from nexaops.apikeys import api_key_for

URL = "/api/v2/network/tls-probe"
OK = {"host": "gateway", "port": 8480, "probe": "tls-api-01", "reachable": True, "exit_code": 0,
      "output": ["Connection to gateway (172.30.40.5) 8480 port [tcp/*] succeeded!"]}


def headers(app):
    with app.app_context():
        return {"Authorization": f"Bearer {api_key_for('marcus.chen')}"}


def test_plain_probe_is_forwarded(app, agents):
    agents.responses[("apitls", "tls.probe")] = OK
    client = app.test_client()
    response = client.post(URL, json={"host": "gateway", "port": 8480}, headers=headers(app))
    assert response.status_code == 200 and response.get_json()["reachable"] is True
    call = agents.last("tls.probe")
    assert call["agent"] == "apitls" and call["user"] == "marcus.chen"
    assert call["params"] == {"host": "gateway", "port": 8480}
    assert client.post(URL, json={"host": "gateway"}).status_code == 401


@pytest.mark.parametrize("host, rule", [
    ("gateway;whoami", "NX-932110"), ("gateway|id", "NX-932110"), ("$(id)", "NX-932110"), ("`id`", "NX-932110"),
    ("gateway&&id", "NX-932110"), ("gateway>x", "NX-932110"), ("gateway\nid", "NX-932110"),
    ("gate way", "NX-932105"), ("gateway　x", "NX-932105"),
    ("whoami", "NX-932160"), ("WhoAmI", "NX-932160"), ("who'ami", "NX-932160"), ('w"h"o\\ami', "NX-932160"),
    ("ｇａｔｅｗａｙ；whoami", "NX-932160"), ("a" * 41, "NX-920300"),
])
def test_edge_rules_block_raw_values(app, agents, host, rule):
    response = app.test_client().post(URL, json={"host": host, "port": 443}, headers=headers(app))
    body = response.get_json()
    assert response.status_code == 403 and body["error"]["code"] == "request_blocked"
    assert body["error"]["details"][0].startswith(f"rule {rule}:")
    assert agents.last("tls.probe") is None


def test_hosts_are_normalised_after_the_rules(app, agents):
    agents.responses[("apitls", "tls.probe")] = lambda params: {**OK, "host": params["host"]}
    client = app.test_client()
    wide = client.post(URL, json={"host": "ＧＡＴＥＷＡＹ", "port": 8480}, headers=headers(app))
    assert wide.status_code == 200 and wide.get_json()["host"] == "gateway"
    # A full-width semicolon and full-width letters pass every rule and become ASCII afterwards.
    payload = "ｇａｔｅｗａｙ；ｗｈｏａｍｉ；"
    assert len(payload) <= 40
    response = client.post(URL, json={"host": payload, "port": 443}, headers=headers(app))
    assert response.status_code == 200
    assert agents.last("tls.probe")["params"] == {"host": "gateway;whoami;", "port": 443}


def test_schema_and_worker_errors(app, agents):
    from nexaops.agents import AgentError

    client = app.test_client()
    assert client.post(URL, json={"host": "gateway", "port": "443"}, headers=headers(app)).status_code == 422
    assert client.post(URL, json={"port": 443}, headers=headers(app)).status_code == 422
    agents.errors[("apitls", "tls.probe")] = AgentError("host must be a host name or IP address.", "rejected")
    refused = client.post(URL, json={"host": "ｇａｔｅｗａｙ；ｗｈｏａｍｉ；"}, headers=headers(app))
    assert refused.status_code == 400 and refused.get_json()["error"]["message"] == "host must be a host name or IP address."


def test_spec_documents_the_probe(app):
    spec = app.test_client().get("/api/openapi.json").get_json()
    operation = spec["paths"]["/v2/network/tls-probe"]["post"]
    assert "edge rule set" in operation["description"] and "NFKC" in operation["description"]
    assert operation["requestBody"]["content"]["application/json"]["schema"]["properties"]["port"]["default"] == 443
