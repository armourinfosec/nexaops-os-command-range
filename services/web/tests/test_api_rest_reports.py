"""Lab 15 routes: POST /api/v2/reports (nested JSON body) and the export folder downloads (report-api-01)."""
from nexaops.apikeys import api_key_for

BODY = {"type": "availability", "period": {"from": "2026-11-01", "to": "2026-11-30"},
        "output": {"title": "November availability", "format": "gzip"}}


def headers(app):
    with app.app_context():
        return {"Authorization": f"Bearer {api_key_for('marcus.chen')}"}


def test_export_flattens_the_nested_body_for_the_worker(app, agents):
    agents.responses[("apireport", "reports.export")] = {"id": "EXP-20261203-0004", "file": "EXP-20261203-0004.txt",
                                                         "format": "text", "size": 900}
    client = app.test_client()
    payload = {**BODY, "output": {"title": 'x"; id > exports/proof.txt; echo "'}}
    response = client.post("/api/v2/reports", json=payload, headers=headers(app))
    assert response.status_code == 201 and response.headers["Location"] == "/api/v2/reports/files/EXP-20261203-0004.txt"
    assert response.get_json()["download"] == "/api/v2/reports/files/EXP-20261203-0004.txt"
    call = agents.last("reports.export")
    assert call["agent"] == "apireport" and call["user"] == "marcus.chen"
    assert call["params"] == {"type": "availability", "period_from": "2026-11-01", "period_to": "2026-11-30",
                              "title": 'x"; id > exports/proof.txt; echo "', "format": "text"}
    client.post("/api/v2/reports", json=BODY, headers=headers(app))
    assert agents.last("reports.export")["params"]["format"] == "gzip"
    assert client.post("/api/v2/reports", json=BODY).status_code == 401


def test_export_body_is_checked_against_its_schema(app, agents):
    client = app.test_client()
    for bad in ({**BODY, "period": {"from": "last month", "to": "2026-11-30"}},
                {**BODY, "output": {"format": "text"}},
                {**BODY, "output": {"title": "x", "format": "pdf"}},
                {"type": "availability", "period": {"from": "2026-11-01", "to": "2026-11-30"}}):
        response = client.post("/api/v2/reports", json=bad, headers=headers(app))
        assert response.status_code == 422 and response.get_json()["error"]["code"] == "validation_failed"
    assert client.post("/api/v2/reports", data="type=availability", headers={
        **headers(app), "Content-Type": "application/x-www-form-urlencoded"}).status_code == 415
    assert agents.last("reports.export") is None
    spec = client.get("/api/openapi.json").get_json()
    schema = spec["paths"]["/v2/reports"]["post"]["requestBody"]["content"]["application/json"]["schema"]
    assert schema["properties"]["output"]["properties"]["title"]["type"] == "string"
    assert "/v2/reports/files/{name}" in spec["paths"]


def test_export_files_list_and_download(app, agents):
    agents.responses[("apireport", "reports.files")] = {"files": [{"file": "proof.txt", "size": 64}]}
    agents.responses[("apireport", "reports.download")] = {"file": "proof.txt", "size": 21,
                                                           "content_b64": "dWlkPTEwMDAxKHN2Yy1hZ2VudCkK"}
    client = app.test_client()
    assert client.get("/api/v2/reports/files", headers=headers(app)).get_json()["files"][0]["file"] == "proof.txt"
    response = client.get("/api/v2/reports/files/proof.txt", headers=headers(app))
    assert response.status_code == 200 and response.data == b"uid=10001(svc-agent)\n"
    assert response.mimetype == "text/plain" and "proof.txt" in response.headers["Content-Disposition"]
    assert agents.last("reports.download")["params"] == {"file": "proof.txt"}


def test_missing_export_is_a_404(app, agents):
    from nexaops.agents import AgentError

    agents.errors[("apireport", "reports.download")] = AgentError("Export file not found.", "rejected")
    response = app.test_client().get("/api/v2/reports/files/nope.txt", headers=headers(app))
    assert response.status_code == 404 and response.get_json()["error"] == {
        "code": "not_found", "message": "Export file not found."}
