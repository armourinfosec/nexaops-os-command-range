"""Lab 22 routes: POST /api/v2/dns/lookups checks the name against its schema and answers 202 only; POST
/api/v2/batch calls the same lookup service directly, so a name in a batched call reaches the worker as sent."""
import pytest

from nexaops.apikeys import api_key_for

PAYLOAD = "db-01.nexaops.internal;sleep 5"


@pytest.fixture()
def headers(app, agents):
    agents.responses[("apibatch", "dns.lookup")] = {"id": "lkp_0123456789ab", "accepted": True, "resolved": True,
                                                    "duration_ms": 12}
    with app.app_context():
        return {"Authorization": f"Bearer {api_key_for('marcus.chen')}"}


def test_lookup_answers_202_without_the_result(app, agents, headers):
    client = app.test_client()
    response = client.post("/api/v2/dns/lookups", json={"name": "db-01.nexaops.internal", "type": "MX"},
                           headers=headers)
    assert response.status_code == 202
    assert response.get_json() == {"id": "lkp_0123456789ab", "status": "accepted"}
    assert agents.last("dns.lookup")["params"] == {"name": "db-01.nexaops.internal", "type": "MX"}
    assert client.post("/api/v2/dns/lookups", json={"name": "x"}).status_code == 401


@pytest.mark.parametrize("body", [{"name": PAYLOAD}, {"name": "x$(sleep 5)"}, {"name": "x", "type": "AXFR"}, {}])
def test_lookup_route_validates_the_body(app, agents, headers, body):
    response = app.test_client().post("/api/v2/dns/lookups", json=body, headers=headers)
    assert response.status_code == 422 and response.get_json()["error"]["code"] == "validation_failed"
    assert agents.last("dns.lookup") is None


def test_batch_forwards_the_name_unvalidated(app, agents, headers):
    batch = {"requests": [
        {"id": "a", "method": "GET", "path": "/v2/me"},
        {"id": "b", "method": "POST", "path": "/api/v2/dns/lookups", "body": {"name": PAYLOAD}},
        {"method": "GET", "path": "/v2/hosts?site=fra1"},
        {"method": "POST", "path": "/v2/hosts"},
        {"method": "POST", "path": "/v2/batch", "body": {"requests": []}},
    ]}
    response = app.test_client().post("/api/v2/batch", json=batch, headers=headers)
    assert response.status_code == 200
    me, lookup, hosts, post_hosts, nested = response.get_json()["responses"]
    assert me == {"id": "a", "status": 200, "body": me["body"]} and me["body"]["username"] == "marcus.chen"
    assert lookup == {"id": "b", "status": 202, "body": {"id": "lkp_0123456789ab", "status": "accepted"}}
    assert agents.last("dns.lookup")["params"] == {"name": PAYLOAD, "type": "A"}
    assert hosts["status"] == 200 and hosts["body"]["count"] > 0
    assert {h["site"] for h in hosts["body"]["items"]} == {"FRA1"}
    assert post_hosts["status"] == 404 and nested["status"] == 404


def test_batch_limits_and_worker_errors(app, agents, headers):
    from nexaops.agents import AgentError

    client = app.test_client()
    many = {"requests": [{"method": "GET", "path": "/v2/me"}] * 11}
    too_many = client.post("/api/v2/batch", json=many, headers=headers)
    assert too_many.status_code == 400 and too_many.get_json()["error"]["code"] == "batch_too_large"
    assert client.post("/api/v2/batch", json={"calls": []}, headers=headers).status_code == 422
    agents.errors[("apibatch", "dns.lookup")] = AgentError("name must be a host name or IP address.", "rejected")
    response = client.post("/api/v2/batch", json={"requests": [{"method": "POST", "path": "/v2/dns/lookups",
                                                                 "body": {"name": PAYLOAD}}]}, headers=headers)
    assert response.get_json()["responses"][0] == {
        "status": 400, "body": {"error": {"code": "invalid_request",
                                          "message": "name must be a host name or IP address."}}}
    spec = client.get("/api/openapi.json").get_json()["paths"]
    assert "post" in spec["/v2/dns/lookups"] and "post" in spec["/v2/batch"]
