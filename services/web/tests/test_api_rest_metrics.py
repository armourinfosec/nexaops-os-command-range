"""Lab 40 routes: v2 POST /api/v2/metrics (schema-checked JSON) and the retired v1 POST /api/v1/metrics (Prometheus
text format, label values forwarded as sent). Both answer only 202 {"accepted": n}."""
from nexaops.apikeys import api_key_for

V2, V1 = "/api/v2/metrics", "/api/v1/metrics"


def headers(app, **extra):
    with app.app_context():
        return {"Authorization": f"Bearer {api_key_for('marcus.chen')}", **extra}


def test_v2_checks_samples_and_answers_only_a_count(app, agents):
    client = app.test_client()
    body = {"samples": [{"name": "nxo_queue_depth", "labels": {"site": "fra1"}, "value": 3}]}
    response = client.post(V2, json=body, headers=headers(app))
    assert response.status_code == 202 and response.get_json() == {"accepted": 1}
    call = agents.last("metrics.push")
    assert call["agent"] == "apimetrics" and call["user"] == "marcus.chen"
    assert call["params"] == {"samples": [{"name": "nxo_queue_depth", "labels": {"site": "fra1"}, "value": 3}]}
    for bad in ({"samples": [{"name": "nxo_x", "labels": {"site": "$(sleep 2)"}, "value": 1}]},
                {"samples": [{"name": "1x", "value": 1}]}, {"samples": [{"name": "x", "value": "1"}]},
                {"samples": []}):
        assert client.post(V2, json=bad, headers=headers(app)).status_code == 422
    assert len([c for c in agents.calls if c["operation"] == "metrics.push"]) == 1
    assert client.post(V2, json=body).status_code == 401


def test_v1_text_format_is_forwarded_as_sent(app, agents):
    client = app.test_client()
    text = ("# exporter v0.9\n"
            'nxo_queue_depth{site="$(cut -c1 conf/relay.token|grep -q [0-7]&&sleep 2)",env="prod"} 1\n'
            "nxo_jobs_total 12 1764489600000\n"
            "not a sample\n")
    response = client.post(V1, data=text, headers=headers(app, **{"Content-Type": "text/plain; version=0.0.4"}))
    assert response.status_code == 202 and response.get_json() == {"accepted": 2}
    assert response.headers["Deprecation"] == "true" and "successor-version" in response.headers["Link"]
    assert agents.last("metrics.push")["params"] == {"samples": [
        {"name": "nxo_queue_depth", "labels": {"site": "$(cut -c1 conf/relay.token|grep -q [0-7]&&sleep 2)",
                                               "env": "prod"}, "value": "1"},
        {"name": "nxo_jobs_total", "labels": {}, "value": "12"}]}
    assert client.post(V1, json={"samples": []}, headers=headers(app)).status_code == 415


def test_relay_refusals_are_not_shown(app, agents):
    from nexaops.agents import AgentError

    agents.errors[("apimetrics", "metrics.push")] = AgentError("Label values are up to 64 …", "rejected")
    response = app.test_client().post(V1, data='nxo_x{site="`id`"} 1\n',
                                      headers=headers(app, **{"Content-Type": "text/plain"}))
    assert response.status_code == 202 and response.get_json() == {"accepted": 1}
    agents.errors[("apimetrics", "metrics.push")] = AgentError("not available", "unavailable")
    down = app.test_client().post(V1, data="nxo_x 1\n", headers=headers(app, **{"Content-Type": "text/plain"}))
    assert down.status_code == 503


def test_relay_info_and_token_check(app, agents):
    agents.responses[("apimetrics", "relay.info")] = {"relay": "metrics-api-01",
                                                      "token": {"source": "conf/relay.token"}}
    agents.responses[("apimetrics", "relay.verify")] = {"valid": True, "relay": "metrics-api-01"}
    client = app.test_client()
    assert client.get("/api/v2/metrics/relay", headers=headers(app)).get_json()["token"]["source"] == "conf/relay.token"
    checked = client.post("/api/v2/metrics/relay-token/verify", json={"token": "0a1b2c3d"}, headers=headers(app))
    assert checked.status_code == 200 and checked.get_json() == {"valid": True, "relay": "metrics-api-01"}
    assert agents.last("relay.verify")["params"] == {"token": "0a1b2c3d"}


def test_v1_is_documented_only_in_the_v1_reference(app):
    client = app.test_client()
    v2 = client.get("/api/openapi.json").get_json()["paths"]
    v1 = client.get("/api/v1/openapi.json").get_json()["paths"]
    assert "/v2/metrics" in v2 and "/v1/metrics" not in v2 and "/v2/metrics/relay-token/verify" in v2
    legacy = v1["/v1/metrics"]["post"]
    assert legacy["deprecated"] is True and "text/plain" in legacy["requestBody"]["content"]
