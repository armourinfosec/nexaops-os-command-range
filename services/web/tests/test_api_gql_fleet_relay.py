"""Lab 61 routes: GET /api/v2/fleet/relay and the fleet gateway's relay mutations (introspection off, so only field
suggestions name them). Lab 37's Query suggestions must stay as they are."""
import pytest

from nexaops.agents import AgentError
from nexaops.apikeys import api_key_for

PAYLOAD = r"\001\047\073cat conf/relay-signing.key\073#"
TASK = {"taskId": "RT-1", "relayId": "rly-ams1-0a1b2c", "label": PAYLOAD, "queued": True, "queuedAt": "x",
        "command": r"nxo-relay --relay rly-ams1-0a1b2c --label $'\001\';cat conf/relay-signing.key;#'"}


@pytest.fixture()
def headers(app):
    with app.app_context():
        return {"Authorization": f"Bearer {api_key_for('marcus.chen')}"}


def fleet(app, headers, query, variables=None):
    return app.test_client().post("/graphql/fleet", json={"query": query, "variables": variables or {}},
                                  headers=headers).get_json()


def test_rest_lists_the_relays(app, agents, headers):
    listing = {"relays": [{"relayId": "rly-ams1-0a1b2c", "site": "AMS1", "pending": [], "lastFlush": None}],
               "tasks": "Tasks are queued on a relay and flushed to its upstream through the fleet gateway "
                        "(GraphQL, /graphql/fleet)."}
    agents.responses[("gqlrelay", "relay.list")] = listing
    client = app.test_client()
    assert client.get("/api/v2/fleet/relay", headers=headers).get_json() == listing
    assert agents.last("relay.list")["agent"] == "gqlrelay"
    assert client.get("/api/v2/fleet/relay").status_code == 401
    operation = client.get("/api/openapi.json").get_json()["paths"]["/v2/fleet/relay"]["get"]
    assert operation["tags"] == ["Fleet"] and "/graphql/fleet" in operation["description"]
    assert "queueRelayTask" not in operation["description"] and "flushRelayQueue" not in operation["description"]


def test_suggestions_name_the_mutations_and_lab_37_is_unchanged(app, headers):
    assert "introspection" in fleet(app, headers, '{ __type(name: "Mutation") { fields { name } } }')[
        "errors"][0]["message"].lower()
    for misspelt, name in (("queueRelay", "queueRelayTask"), ("addRelayTask", "queueRelayTask"),
                           ("flushQueue", "flushRelayQueue"), ("runRelayQueue", "flushRelayQueue")):
        message = fleet(app, headers, "mutation { %s }" % misspelt)["errors"][0]["message"]
        assert f"Did you mean '{name}'" in message, message
    for misspelt in ("diagnostics", "agentDiagnostic", "fleetDiagnostics"):
        message = fleet(app, headers, "{ %s }" % misspelt)["errors"][0]["message"]
        assert "Did you mean 'agentDiagnostics'" in message and "Relay" not in message, message
    console = app.test_client().post("/graphql", json={"query": "mutation { flushQueue }"}, headers=headers)
    assert "flushRelayQueue" not in console.get_json()["errors"][0]["message"]      # fleet gateway only


def test_queue_and_flush_forward_to_the_relay(app, agents, headers):
    agents.responses[("gqlrelay", "relay.queue")] = TASK
    agents.responses[("gqlrelay", "relay.flush")] = {"relayId": "rly-ams1-0a1b2c", "ran": 1,
                                                     "output": ["nxo-relay: forwarded", "rsk-x"], "flushedAt": "x"}
    queued = fleet(app, headers, "mutation($r: ID!, $l: String!) { queueRelayTask(relayId: $r, label: $l) "
                                 "{ taskId command queued } }", {"r": "rly-ams1-0a1b2c", "l": PAYLOAD})
    assert queued["data"]["queueRelayTask"] == {"taskId": "RT-1", "command": TASK["command"], "queued": True}
    call = agents.last("relay.queue")
    assert call["agent"] == "gqlrelay" and call["user"] == "marcus.chen"
    assert call["params"] == {"relayId": "rly-ams1-0a1b2c", "label": PAYLOAD}
    flushed = fleet(app, headers, 'mutation { flushRelayQueue(relayId: "rly-ams1-0a1b2c") { ran output } }')
    assert flushed["data"]["flushRelayQueue"] == {"ran": 1, "output": ["nxo-relay: forwarded", "rsk-x"]}
    assert agents.last("relay.flush")["params"] == {"relayId": "rly-ams1-0a1b2c"}


def test_relay_errors_and_auth(app, agents, headers):
    agents.errors[("gqlrelay", "relay.queue")] = AgentError(
        "label may not contain ; | & $ or backticks (120 characters at most).", "rejected")
    data = fleet(app, headers, 'mutation { queueRelayTask(relayId: "rly-ams1-0a1b2c", label: "a;id") { taskId } }')
    assert data["data"] is None and data["errors"][0]["message"].startswith("label may not contain")
    assert app.test_client().post("/graphql/fleet", json={"query": "mutation { flushRelayQueue(relayId: \"x\") "
                                                                    "{ ran } }"}).status_code == 401
