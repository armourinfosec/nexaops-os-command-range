"""Lab 34 fields: portOpen answers true/false through portcheck-gql-01; aliases put many checks in one rate-limited
request; unlockMaintenance forwards the PIN."""
import pytest

from nexaops.api.graphql import port_checks
from nexaops.apikeys import api_key_for


@pytest.fixture(autouse=True)
def fresh_limits(monkeypatch):
    port_checks._recent.clear()
    yield
    port_checks._recent.clear()


def gql(app, query, variables=None):
    with app.app_context():
        headers = {"Authorization": f"Bearer {api_key_for('marcus.chen')}"}
    return app.test_client().post("/graphql", json={"query": query, "variables": variables or {}}, headers=headers)


def test_port_open_answers_a_boolean(app, agents):
    agents.responses[("gqlports", "ports.check")] = lambda p: {"open": p["port"] == 443, "host": p["host"]}
    data = gql(app, '{ https: portOpen(host: "web-01.nexaops.internal", port: 443) '
                    'telnet: portOpen(host: "web-01.nexaops.internal", port: 23) }').get_json()
    assert data == {"data": {"https": True, "telnet": False}}
    call = agents.last("ports.check")
    assert call["agent"] == "gqlports" and call["user"] == "marcus.chen"
    assert call["params"] == {"host": "web-01.nexaops.internal", "port": 23}


def test_aliases_run_many_checks_in_one_request(app, agents):
    agents.responses[("gqlports", "ports.check")] = lambda p: {"open": "^..7" in p["host"]}
    fields = " ".join(f'd{d}: portOpen(host: ";grep -q ^..{d} conf/maintenance.pin #", port: 22)' for d in range(10))
    data = gql(app, "{ " + fields + " }").get_json()["data"]
    assert [name for name, value in data.items() if value] == ["d7"]
    checks = [c for c in agents.calls if c["operation"] == "ports.check"]
    assert len(checks) == 10 and checks[0]["params"]["host"] == ";grep -q ^..0 conf/maintenance.pin #"


def test_rate_limit_counts_requests_not_checks(app, agents, monkeypatch):
    now = [1000.0]
    monkeypatch.setattr(port_checks, "_clock", lambda: now[0])
    agents.responses[("gqlports", "ports.check")] = {"open": True}
    many = "{ " + " ".join(f"p{i}: portOpen(host: \"10.0.0.{i}\", port: 22)" for i in range(50)) + " }"
    for _ in range(10):
        assert "errors" not in gql(app, many).get_json()
    assert len([c for c in agents.calls if c["operation"] == "ports.check"]) == 500
    refused = gql(app, '{ portOpen(host: "10.0.0.1", port: 22) }')
    assert refused.status_code == 400
    assert refused.get_json()["errors"][0]["message"].startswith(
        "Rate limit exceeded: port checks are limited to 10 requests a minute per API key.")
    assert gql(app, "{ me { username } }").status_code == 200          # other queries are not limited
    now[0] += 60
    assert gql(app, '{ portOpen(host: "10.0.0.1", port: 22) }').status_code == 200


def test_one_request_may_hold_at_most_100_checks(app, agents):
    agents.responses[("gqlports", "ports.check")] = {"open": True}
    too_many = "{ " + " ".join(f"p{i}: portOpen(host: \"10.0.0.1\", port: 22)" for i in range(101)) + " }"
    refused = gql(app, too_many)
    assert refused.status_code == 400
    assert refused.get_json()["errors"][0]["message"] == "A request may contain at most 100 port checks."
    assert agents.last("ports.check") is None


def test_unlock_maintenance(app, agents):
    from nexaops.agents import AgentError

    agents.responses[("gqlports", "maintenance.unlock")] = {"unlocked": True, "agent": "portcheck-gql-01",
                                                            "session_until": "2026-12-03T10:30:00Z",
                                                            "opened_by": "marcus.chen"}
    data = gql(app, 'mutation { unlockMaintenance(pin: "042917") { unlocked agent sessionUntil } }').get_json()
    assert data["data"]["unlockMaintenance"] == {"unlocked": True, "agent": "portcheck-gql-01",
                                                 "sessionUntil": "2026-12-03T10:30:00Z"}
    assert agents.last("maintenance.unlock")["params"] == {"pin": "042917"}
    agents.errors[("gqlports", "maintenance.unlock")] = AgentError("Wrong maintenance PIN. 4 attempts left.",
                                                                   "rejected")
    data = gql(app, 'mutation { unlockMaintenance(pin: "000000") { unlocked } }').get_json()
    assert data["data"] is None and data["errors"][0]["message"] == "Wrong maintenance PIN. 4 attempts left."
