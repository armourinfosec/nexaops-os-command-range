"""Lab 14 route: GET /api/v2/diagnostics/ping/{target} forwards the decoded path segment to api-probe-01."""
from nexaops.apikeys import api_key_for


def test_ping_route_forwards_the_decoded_path(app, agents):
    with app.app_context():
        headers = {"Authorization": f"Bearer {api_key_for('marcus.chen')}"}
    agents.responses[("apiping", "api.ping")] = {"target": "x", "reachable": True, "output": ["ok"]}
    client = app.test_client()
    response = client.get("/api/v2/diagnostics/ping/127.0.0.1%3Bwhoami?count=1", headers=headers)
    assert response.status_code == 200 and response.get_json()["reachable"] is True
    call = agents.last("api.ping")
    assert call["agent"] == "apiping" and call["user"] == "marcus.chen"
    assert call["params"] == {"target": "127.0.0.1;whoami", "count": "1"}
    assert client.get("/api/v2/diagnostics/ping/x").status_code == 401
    spec = client.get("/api/openapi.json").get_json()
    assert spec["paths"]["/v2/diagnostics/ping/{target}"]["get"]["parameters"][0]["in"] == "path"


def test_ping_route_maps_worker_errors(app, agents):
    from nexaops.agents import AgentError

    with app.app_context():
        headers = {"Authorization": f"Bearer {api_key_for('marcus.chen')}"}
    agents.errors[("apiping", "api.ping")] = AgentError("target must be a host name or IP address.", "rejected")
    response = app.test_client().get("/api/v2/diagnostics/ping/bad", headers=headers)
    assert response.status_code == 400
    assert response.get_json()["error"] == {"code": "invalid_request",
                                            "message": "target must be a host name or IP address."}
