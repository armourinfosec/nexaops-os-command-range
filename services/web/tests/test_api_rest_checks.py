"""Lab 21 routes: /api/v2/checks. PATCH bodies are checked against the schema; the same update sent as POST with
X-HTTP-Method-Override reaches the worker as sent; /run runs the stored check."""
import pytest

from nexaops.apikeys import api_key_for

PAYLOAD = "127.0.0.1 22;whoami #"
CHECK = {"id": 101, "name": "Customer portal HTTPS", "host": "web-01.nexaops.internal", "port": 443}


@pytest.fixture()
def headers(app, agents):
    agents.responses[("apichecks", "checks.list")] = {"items": [CHECK]}
    agents.responses[("apichecks", "checks.update")] = lambda params: {**CHECK, **params}
    agents.responses[("apichecks", "checks.run")] = {**CHECK, "status": "up", "output": []}
    with app.app_context():
        return {"Authorization": f"Bearer {api_key_for('marcus.chen')}"}


def test_list_get_and_run(app, agents, headers):
    client = app.test_client()
    assert client.get("/api/v2/checks", headers=headers).get_json() == {"items": [CHECK], "count": 1}
    assert client.get("/api/v2/checks/101", headers=headers).get_json()["host"] == CHECK["host"]
    missing = client.get("/api/v2/checks/7", headers=headers)
    assert missing.status_code == 404 and missing.get_json()["error"]["code"] == "not_found"
    ran = client.post("/api/v2/checks/101/run", headers=headers)
    assert ran.status_code == 200 and ran.get_json()["status"] == "up"
    assert agents.last("checks.run")["params"] == {"id": 101} and agents.last()["user"] == "marcus.chen"
    assert client.post("/api/v2/checks/101/run").status_code == 401


def test_patch_is_validated(app, agents, headers):
    client = app.test_client()
    bad = client.patch("/api/v2/checks/101", json={"host": PAYLOAD}, headers=headers)
    assert bad.status_code == 422 and bad.get_json()["error"]["code"] == "validation_failed"
    assert client.patch("/api/v2/checks/101", json={"port": "443"}, headers=headers).status_code == 422
    assert client.patch("/api/v2/checks/101", json={"owner": "x"}, headers=headers).status_code == 422
    assert agents.last("checks.update") is None
    ok = client.patch("/api/v2/checks/101", json={"host": "web-02.nexaops.internal", "port": 8443}, headers=headers)
    assert ok.status_code == 200 and ok.get_json()["host"] == "web-02.nexaops.internal"
    assert agents.last("checks.update")["params"] == {"id": 101, "host": "web-02.nexaops.internal", "port": 8443}


def test_method_override_reaches_the_worker_unvalidated(app, agents, headers):
    client = app.test_client()
    assert client.post("/api/v2/checks/101", json={"host": PAYLOAD}, headers=headers).status_code == 405
    stored = client.post("/api/v2/checks/101", json={"host": PAYLOAD},
                         headers={**headers, "X-HTTP-Method-Override": "PATCH"})
    assert stored.status_code == 200 and stored.get_json()["host"] == PAYLOAD
    assert agents.last("checks.update")["params"] == {"id": 101, "host": PAYLOAD}


def test_worker_refusal_and_documentation(app, agents, headers):
    from nexaops.agents import AgentError

    agents.errors[("apichecks", "checks.update")] = AgentError("host must be a host name or IP address.", "rejected")
    response = app.test_client().post("/api/v2/checks/101", json={"host": PAYLOAD},
                                      headers={**headers, "X-HTTP-Method-Override": "PATCH"})
    assert response.status_code == 400
    assert response.get_json()["error"]["message"] == "host must be a host name or IP address."
    paths = app.test_client().get("/api/openapi.json").get_json()["paths"]
    item = paths["/v2/checks/{id}"]
    assert set(item) == {"get", "patch"} and "X-HTTP-Method-Override" in item["patch"]["description"]
    assert item["patch"]["requestBody"]["content"]["application/json"]["schema"]["properties"]["host"]["pattern"]
    assert "post" in paths["/v2/checks/{id}/run"]
