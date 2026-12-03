"""Lab 37 field: Query.agentDiagnostics on /graphql/fleet (introspection off, suggestions on) reaches fleet-gql-01."""
from nexaops.agents import AgentError
from nexaops.apikeys import api_key_for


def gql(app, query, variables=None, path="/graphql/fleet", auth=True):
    with app.app_context():
        headers = {"Authorization": f"Bearer {api_key_for('marcus.chen')}"} if auth else {}
    return app.test_client().post(path, json={"query": query, "variables": variables or {}}, headers=headers)


def test_introspection_is_refused_but_suggestions_name_the_field(app):
    for query in ("{ __schema { queryType { fields { name } } } }", '{ __type(name: "Query") { fields { name } } }'):
        assert "introspection" in gql(app, query).get_json()["errors"][0]["message"].lower()
    for misspelt in ("diagnostics", "agentDiagnostic", "fleetDiagnostics"):
        message = gql(app, "{ %s }" % misspelt).get_json()["errors"][0]["message"]
        assert "Did you mean 'agentDiagnostics'" in message, message
    missing = gql(app, "{ agentDiagnostics }").get_json()["errors"][0]["message"]
    assert "argument 'probe' of type 'String!' is required" in missing
    argument = gql(app, '{ agentDiagnostics(prob: "uptime") }').get_json()["errors"][0]["message"]
    assert "Did you mean 'probe'" in argument


def test_agent_diagnostics_forwards_the_probe(app, agents):
    agents.responses[("gqlfleet", "fleet.diagnostics")] = {"probe": "x", "node": "fleet-gql-01", "exit_code": 0,
                                                           "output": ["up 42 min", "load average: 0.10, 0.20, 0.30"]}
    data = gql(app, '{ agentDiagnostics(probe: "uptime") }').get_json()
    assert data == {"data": {"agentDiagnostics": ["up 42 min", "load average: 0.10, 0.20, 0.30"]}}
    probe = "x; xargs -0 -n1 < /proc/7/environ #"
    gql(app, "query($p: String!) { agentDiagnostics(probe: $p) }", {"p": probe})
    call = agents.last("fleet.diagnostics")
    assert call["agent"] == "gqlfleet" and call["user"] == "marcus.chen" and call["params"] == {"probe": probe}


def test_agent_diagnostics_errors_auth_and_scope(app, agents):
    agents.errors[("gqlfleet", "fleet.diagnostics")] = AgentError(
        "probe must be one of: uptime, disk, memory, enrolment.", "rejected")
    data = gql(app, '{ agentDiagnostics(probe: "uptime;id") }').get_json()
    assert data["data"] is None and data["errors"][0]["message"] == "probe must be one of: uptime, disk, memory, enrolment."
    assert gql(app, '{ agentDiagnostics(probe: "uptime") }', auth=False).status_code == 401
    console = gql(app, '{ agentDiagnostics(probe: "uptime") }', path="/graphql").get_json()
    assert "Cannot query field 'agentDiagnostics'" in console["errors"][0]["message"]
