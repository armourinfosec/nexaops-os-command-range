"""Lab 18 routes: GET /api/v2/logs/exports (typed) and the retired GET /api/v1/logs/export (free-text filter)."""
from nexaops.apikeys import api_key_for


def _headers(app):
    with app.app_context():
        return {"Authorization": f"Bearer {api_key_for('marcus.chen')}"}


def test_v2_export_checks_its_settings_before_the_worker(app, agents):
    headers = _headers(app)
    agents.responses[("apilogexport", "logs.export")] = {"files": [], "count": 0}
    client = app.test_client()
    ok = client.get("/api/v2/logs/exports?pattern=rotated&older_than_days=7", headers=headers)
    assert ok.status_code == 200
    call = agents.last("logs.export")
    assert call["agent"] == "apilogexport" and call["params"] == {"pattern": "rotated", "older_than_days": 7}
    assert client.get("/api/v2/logs/exports?pattern=*.log", headers=headers).status_code == 400
    bad_days = client.get("/api/v2/logs/exports?older_than_days=1;id", headers=headers)
    assert bad_days.get_json()["error"]["message"] == "older_than_days must be between 0 and 90."
    assert len(agents.calls) == 1


def test_v1_export_still_answers_with_the_filter_unchanged(app, agents):
    with app.app_context():
        key = api_key_for("marcus.chen")
    agents.responses[("apilogexport", "logs.export.v1")] = {"files": ["logs/nexaops-api/api.log"], "count": 1}
    client = app.test_client()
    response = client.get("/api/v1/logs/export?filter=-name%20api.log%20-exec%20id%20%3B", headers={"X-API-Key": key})
    assert response.status_code == 200 and response.headers["Deprecation"] == "true"
    assert "successor-version" in response.headers["Link"]
    call = agents.last("logs.export.v1")
    assert call["agent"] == "apilogexport" and call["user"] == "marcus.chen"
    assert call["params"] == {"filter": "-name api.log -exec id ;"}
    assert client.get("/api/v1/logs/export").status_code == 401


def test_v1_is_documented_only_in_the_v1_reference(app):
    client = app.test_client()
    v2 = client.get("/api/openapi.json").get_json()
    v1 = client.get("/api/v1/openapi.json").get_json()
    assert "/v2/logs/exports" in v2["paths"] and "/v1/logs/export" not in v2["paths"]
    assert v2["paths"]["/v2/logs/exports"]["get"]["parameters"][0]["schema"]["enum"] == ["current", "rotated", "all"]
    legacy = v1["paths"]["/v1/logs/export"]["get"]
    assert legacy["deprecated"] is True and legacy["parameters"][0]["name"] == "filter"
    assert "/api/v1/openapi.json" in v2["info"]["description"]
