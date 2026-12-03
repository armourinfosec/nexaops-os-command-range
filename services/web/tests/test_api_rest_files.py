"""Lab 16 routes: PUT /api/v2/files/{name} with a raw body, GET /api/v2/files (files-api-01)."""
import base64

from nexaops.apikeys import api_key_for

RAW = {"Content-Type": "application/octet-stream"}


def headers(app):
    with app.app_context():
        return {"Authorization": f"Bearer {api_key_for('marcus.chen')}"}


def test_upload_forwards_the_decoded_name_and_the_raw_body(app, agents):
    agents.responses[("apifiles", "files.ingest")] = {"name": "x", "size": 12, "sha256": "ab", "checks": []}
    client = app.test_client()
    response = client.put("/api/v2/files/x%22%3Bid%3B%22", data=b"interval=60\n", headers={**headers(app), **RAW})
    assert response.status_code == 201
    call = agents.last("files.ingest")
    assert call["agent"] == "apifiles" and call["user"] == "marcus.chen"
    assert call["params"] == {"name": 'x";id;"', "content_b64": base64.b64encode(b"interval=60\n").decode()}
    assert client.put("/api/v2/files/a.conf", data=b"x", headers=RAW).status_code == 401
    spec = client.get("/api/openapi.json").get_json()
    put = spec["paths"]["/v2/files/{name}"]["put"]
    assert put["parameters"][0]["in"] == "path"
    assert put["requestBody"]["content"]["application/octet-stream"]["schema"]["format"] == "binary"


def test_upload_needs_a_raw_body(app, agents):
    client = app.test_client()
    json_body = client.put("/api/v2/files/a.conf", json={"content": "x"}, headers=headers(app))
    assert json_body.status_code == 415 and json_body.get_json()["error"]["code"] == "unsupported_media_type"
    empty = client.put("/api/v2/files/a.conf", data=b"", headers={**headers(app), **RAW})
    assert empty.status_code == 400 and empty.get_json()["error"]["code"] == "missing_body"
    big = client.put("/api/v2/files/a.conf", data=b"x" * (1024 * 1024 + 1), headers={**headers(app), **RAW})
    assert big.status_code == 413
    assert agents.last("files.ingest") is None


def test_inbox_list_and_worker_errors(app, agents):
    from nexaops.agents import AgentError

    agents.responses[("apifiles", "files.list")] = {"files": [{"name": "agent.conf", "size": 90}]}
    client = app.test_client()
    assert client.get("/api/v2/files", headers=headers(app)).get_json()["files"][0]["name"] == "agent.conf"
    message = "The file name may only contain letters, digits, dots, dashes and underscores."
    agents.errors[("apifiles", "files.ingest")] = AgentError(message, "rejected")
    response = client.put("/api/v2/files/a%20b", data=b"x", headers={**headers(app), **RAW})
    assert response.status_code == 400
    assert response.get_json()["error"] == {"code": "invalid_request", "message": message}
