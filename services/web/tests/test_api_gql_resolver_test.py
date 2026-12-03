"""Lab 58 fields: resolvers and resolverTest(input: {name, server, options, signed}) through resolve-gql-01."""
from nexaops.agents import AgentError
from nexaops.apikeys import api_key_for

TEST = "query ($i: ResolverTestInput!) { resolverTest(input: $i) { command exitCode node output } }"


def gql(app, query, variables=None):
    with app.app_context():
        headers = {"Authorization": f"Bearer {api_key_for('marcus.chen')}"}
    return app.test_client().post("/graphql", json={"query": query, "variables": variables or {}}, headers=headers)


def test_resolvers_are_listed(app, agents):
    agents.responses[("gqlresolve", "resolver.list")] = {"resolvers": [
        {"name": "core-fra1", "address": "127.0.0.11", "description": "Core", "key_name": "resolver-test",
         "key_file": "conf/resolver.tsig"}]}
    data = gql(app, "{ resolvers { name address description keyName keyFile } }").get_json()
    assert data == {"data": {"resolvers": [{"name": "core-fra1", "address": "127.0.0.11", "description": "Core",
                                            "keyName": "resolver-test", "keyFile": "conf/resolver.tsig"}]}}


def test_a_resolver_test_forwards_the_input(app, agents):
    agents.responses[("gqlresolve", "resolver.test")] = {
        "command": "dig +time=1 +tries=1 +tcp @127.0.0.11 web-01.nexaops.internal", "exit_code": 0,
        "node": "resolve-gql-01", "output": ["; <<>> DiG 9.20.30", "web-01.nexaops.internal. 600 IN A 172.30.40.5"]}
    data = gql(app, TEST, {"i": {"name": "web-01.nexaops.internal", "server": "core-fra1",
                                 "options": ["+tcp", "-fconf/resolver.tsig"]}}).get_json()
    assert data["data"]["resolverTest"]["output"][1].endswith("172.30.40.5")
    call = agents.last("resolver.test")
    assert call["agent"] == "gqlresolve" and call["user"] == "marcus.chen"
    assert call["params"] == {"name": "web-01.nexaops.internal", "server": "core-fra1",
                              "options": ["+tcp", "-fconf/resolver.tsig"], "signed": False}
    gql(app, '{ resolverTest(input: {name: "web-01", server: "core-fra1", signed: true}) { command } }')
    assert agents.last("resolver.test")["params"] == {"name": "web-01", "server": "core-fra1", "options": [],
                                                      "signed": True}


def test_policy_refusals_come_back_as_graphql_errors(app, agents):
    agents.errors[("gqlresolve", "resolver.test")] = AgentError(
        "Resolver test policy: -f is not allowed: tests may not read batch files (-f) or bring their own TSIG keys "
        "(-k, -y). Use signed: true to sign with the node's key.", "rejected")
    data = gql(app, TEST, {"i": {"name": "web-01", "server": "core-fra1", "options": ["-f", "x"]}}).get_json()
    assert data["data"] is None and data["errors"][0]["message"].startswith("Resolver test policy: -f is not allowed")
    assert "errors" in gql(app, '{ resolverTest(input: {name: "web-01"}) { command } }').get_json()   # server required
