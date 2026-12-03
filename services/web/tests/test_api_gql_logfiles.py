"""Lab 36 fields: Host.logFiles(namePattern) forwards to files-gql-01; the argument check reads top-level field
arguments only, so the nested namePattern is not checked."""
from nexaops.apikeys import api_key_for

ARGUMENT_MESSAGE = ("Argument check failed: values for host and log file lookups may not start with '-' or "
                    "contain whitespace.")


def gql(app, query, variables=None):
    with app.app_context():
        headers = {"Authorization": f"Bearer {api_key_for('marcus.chen')}"}
    return app.test_client().post("/graphql", json={"query": query, "variables": variables or {}}, headers=headers)


def test_log_files_of_a_host(app, agents):
    agents.responses[("gqlfiles", "files.list")] = {"files": ["auth.log", "nginx/access.log"], "count": 2}
    data = gql(app, '{ host(name: "web-01") { hostname logFiles } }').get_json()
    assert data == {"data": {"host": {"hostname": "web-01", "logFiles": ["auth.log", "nginx/access.log"]}}}
    call = agents.last("files.list")
    assert call["agent"] == "gqlfiles" and call["user"] == "marcus.chen"
    assert call["params"] == {"host": "web-01", "namePattern": "*.log"}


def test_nested_argument_is_forwarded_unchecked(app, agents):
    agents.responses[("gqlfiles", "files.list")] = {"files": ["uid=10001(svc-agent) gid=10001(svc-agent)"]}
    data = gql(app, '{ host(name: "web-01.nexaops.internal") { logFiles(namePattern: "*.log -exec id ;") } }')
    assert data.status_code == 200
    assert data.get_json()["data"]["host"]["logFiles"] == ["uid=10001(svc-agent) gid=10001(svc-agent)"]
    assert agents.last("files.list")["params"] == {"host": "web-01", "namePattern": "*.log -exec id ;"}
    with_variables = gql(app, "query($h: String!, $p: String) { host(name: $h) { logFiles(namePattern: $p) } }",
                         {"h": "db-01", "p": "-name x -delete"})
    assert with_variables.status_code == 200
    assert agents.last("files.list")["params"]["namePattern"] == "-name x -delete"


def test_top_level_arguments_are_checked(app, agents):
    for query, variables in (('{ host(name: "*.log -exec id ;") { hostname } }', None),
                             ('{ host(name: "-x") { hostname } }', None),
                             ("query($n: String!) { host(name: $n) { hostname } }", {"n": "web-01 -exec"}),
                             ('{ hosts(site: "FRA1 x") { hostname } }', None)):
        refused = gql(app, query, variables)
        assert refused.status_code == 400, query
        assert refused.get_json() == {"errors": [{"message": ARGUMENT_MESSAGE}]}
    assert agents.last("files.list") is None
    assert gql(app, '{ hosts(site: "FRA1") { hostname } }').status_code == 200
    assert gql(app, '{ me { username } }').status_code == 200


def test_every_host_can_list_its_files(app, agents):
    agents.responses[("gqlfiles", "files.list")] = lambda p: {"files": [f"{p['host']}/syslog"]}
    hosts = gql(app, '{ hosts(site: "LON-HQ") { hostname logFiles(namePattern: "syslog") } }').get_json()
    rows = hosts["data"]["hosts"]
    assert rows and all(row["logFiles"] == [f"{row['hostname']}/syslog"] for row in rows)
