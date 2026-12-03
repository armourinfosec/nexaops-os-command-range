"""Lab 41 routes: GET /api/v2/backups/{set}/archives and POST /api/v2/backups/{set}/restores (options to restore-api-01)."""
from nexaops.apikeys import api_key_for


def _headers(app):
    with app.app_context():
        return {"Authorization": f"Bearer {api_key_for('marcus.chen')}"}


def test_archives_are_listed_per_set(app, agents):
    agents.responses[("apirestore", "backups.archives")] = {"set": "operations", "archives": [
        {"archive": "ops-config-20261129.tar.gz", "size": 412, "files": 3, "created": "2026-11-29T02:15:00Z"}]}
    response = app.test_client().get("/api/v2/backups/operations/archives", headers=_headers(app))
    assert response.status_code == 200 and response.get_json()["archives"][0]["files"] == 3
    call = agents.last("backups.archives")
    assert call["agent"] == "apirestore" and call["params"] == {"set": "operations"}


def test_restore_forwards_the_options_as_a_list(app, agents):
    agents.responses[("apirestore", "restore.run")] = {
        "restore_id": "RST-0A1B2C3D", "files": [], "exit_code": 0, "output": ["svc-agent", "svc-agent", "svc-agent"]}
    response = app.test_client().post("/api/v2/backups/operations/restores", headers=_headers(app),
                                      json={"archive": "ops-config-20261129.tar.gz", "options": ["--to-comm=whoami"]})
    assert response.status_code == 201, response.get_data(as_text=True)
    assert response.get_json()["output"] == ["svc-agent"] * 3
    call = agents.last("restore.run")
    assert call["user"] == "marcus.chen"
    assert call["params"] == {"set": "operations", "archive": "ops-config-20261129.tar.gz",
                              "options": ["--to-comm=whoami"]}


def test_schema_and_worker_refusals(app, agents):
    from nexaops.agents import AgentError

    client = app.test_client()
    headers = _headers(app)
    not_a_list = client.post("/api/v2/backups/operations/restores", headers=headers,
                             json={"archive": "a.tar.gz", "options": "--wildcards"})
    assert not_a_list.status_code == 422 and "body.options must be of type array" in not_a_list.get_json()["error"]["details"]
    assert client.post("/api/v2/backups/operations/restores", headers=headers, json={"options": []}).status_code == 422
    agents.errors[("apirestore", "restore.run")] = AgentError(
        "Restore policy: --to-command is not allowed (it runs programs or changes paths).", "rejected")
    refused = client.post("/api/v2/backups/operations/restores", headers=headers,
                          json={"archive": "ops-config-20261129.tar.gz", "options": ["--to-command=whoami"]})
    assert refused.status_code == 400
    assert refused.get_json()["error"]["message"].startswith("Restore policy: --to-command is not allowed")
    assert client.post("/api/v2/backups/operations/restores", json={"archive": "x"}).status_code == 401


def test_documented_in_v2(app):
    spec = app.test_client().get("/api/openapi.json").get_json()
    post = spec["paths"]["/v2/backups/{set}/restores"]["post"]
    options = post["requestBody"]["content"]["application/json"]["schema"]["properties"]["options"]
    assert options["type"] == "array" and "restore policy" in options["description"]
    assert "get" in spec["paths"]["/v2/backups/{set}/archives"]
