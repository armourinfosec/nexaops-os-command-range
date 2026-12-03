"""Lab 31 field: Query.dnsLookup is in the ops console schema and forwards its arguments to dns-gql-01."""
from nexaops.agents import AgentError
from nexaops.apikeys import api_key_for


def gql(app, query, variables=None):
    with app.app_context():
        headers = {"Authorization": f"Bearer {api_key_for('marcus.chen')}"}
    return app.test_client().post("/graphql", json={"query": query, "variables": variables or {}}, headers=headers)


def test_introspection_lists_dns_lookup_and_its_arguments(app):
    schema = gql(app, "{ __schema { queryType { fields { name args { name type { name kind } } } } } }").get_json()
    fields = {f["name"]: f for f in schema["data"]["__schema"]["queryType"]["fields"]}
    assert "dnsLookup" in fields
    assert [a["name"] for a in fields["dnsLookup"]["args"]] == ["name", "type"]


def test_dns_lookup_forwards_the_name(app, agents):
    agents.responses[("gqldns", "gql.dns")] = {"name": "x", "type": "A", "resolver": "127.0.0.11", "exit_code": 0,
                                               "duration_ms": 9, "answers": ["Name: db-01.nexaops.internal", "svc-agent"]}
    data = gql(app, '{ dnsLookup(name: "db-01.nexaops.internal;whoami") { type resolver answers } }').get_json()
    assert data["data"]["dnsLookup"] == {"type": "A", "resolver": "127.0.0.11",
                                         "answers": ["Name: db-01.nexaops.internal", "svc-agent"]}
    call = agents.last("gql.dns")
    assert call["agent"] == "gqldns" and call["user"] == "marcus.chen"
    assert call["params"] == {"name": "db-01.nexaops.internal;whoami", "type": "A"}
    via_variables = gql(app, "query($n: String!, $t: String) { dnsLookup(name: $n, type: $t) { name } }",
                        {"n": "mq-01.nexaops.internal", "t": "MX"}).get_json()
    assert "errors" not in via_variables and agents.last("gql.dns")["params"] == {"name": "mq-01.nexaops.internal",
                                                                                  "type": "MX"}


def test_dns_lookup_errors_and_auth(app, agents):
    agents.errors[("gqldns", "gql.dns")] = AgentError("name must be a host name or IP address.", "rejected")
    data = gql(app, '{ dnsLookup(name: "x;id") { answers } }').get_json()
    assert data["data"]["dnsLookup"] is None
    assert data["errors"][0]["message"] == "name must be a host name or IP address."
    anonymous = app.test_client().post("/graphql", json={"query": '{ dnsLookup(name: "x") { answers } }'})
    assert anonymous.status_code == 401
