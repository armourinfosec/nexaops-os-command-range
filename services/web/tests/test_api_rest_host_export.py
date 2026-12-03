"""Lab 20 route: GET /api/v2/hosts/export?fields=...&sort=... forwards the field list as sent."""
from nexaops.apikeys import api_key_for

CSV = {"columns": ["hostname", "address"], "rows": 1, "content": "hostname,address\napp-01,10.20.1.11\n",
       "signature": "sha256=" + "0" * 64}


def _headers(app):
    with app.app_context():
        return {"Authorization": f"Bearer {api_key_for('marcus.chen')}"}


def test_export_forwards_fields_and_sort(app, agents):
    headers = _headers(app)
    agents.responses[("apiexport", "hosts.export")] = CSV
    client = app.test_client()
    response = client.get("/api/v2/hosts/export?fields=hostname,%60%7Bcat,conf/export.key%7D%60&sort=hostname",
                          headers=headers)
    assert response.status_code == 200 and response.get_json()["rows"] == 1
    call = agents.last("hosts.export")
    assert call["agent"] == "apiexport" and call["user"] == "marcus.chen"
    assert call["params"] == {"fields": "hostname,`{cat,conf/export.key}`", "sort": "hostname"}
    csv = client.get("/api/v2/hosts/export?fields=hostname,address&format=csv", headers=headers)
    assert csv.mimetype == "text/csv" and csv.text == CSV["content"]
    assert csv.headers["X-Export-Signature"] == CSV["signature"]
    assert client.get("/api/v2/hosts/export").status_code == 401


def test_export_failures_reach_the_client(app, agents):
    from nexaops.agents import AgentError

    headers = _headers(app)
    agents.errors[("apiexport", "hosts.export")] = AgentError(
        "The export failed: cut: invalid field value ‘ip’", "rejected")
    response = app.test_client().get("/api/v2/hosts/export?fields=hostname,ip", headers=headers)
    assert response.status_code == 400
    assert response.get_json()["error"]["message"] == "The export failed: cut: invalid field value ‘ip’"


def test_export_is_documented(app):
    spec = app.test_client().get("/api/openapi.json").get_json()
    operation = spec["paths"]["/v2/hosts/export"]["get"]
    assert [p["name"] for p in operation["parameters"]] == ["fields", "sort", "format"]
    assert "/v2/hosts" in spec["paths"]
