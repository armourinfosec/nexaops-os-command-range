"""Lab 32 fields: mutation exportInventory writes a file on export-gql-01; exportedFile(s) read it back."""
from nexaops.agents import AgentError
from nexaops.apikeys import api_key_for


def gql(app, query, variables=None, method="post"):
    with app.app_context():
        headers = {"Authorization": f"Bearer {api_key_for('marcus.chen')}"}
    client = app.test_client()
    if method == "get":
        return client.get("/graphql", query_string={"query": query}, headers=headers)
    return client.post("/graphql", json={"query": query, "variables": variables or {}}, headers=headers)


def test_export_mutation_forwards_site_and_file_name(app, agents):
    agents.responses[("gqlexport", "inventory.export")] = {"site": "FRA1", "fileName": "f.csv", "rows": 10,
                                                           "size": 900, "exported_at": "2026-12-03T08:00:00Z"}
    data = gql(app, 'mutation($f: String!) { exportInventory(site: "FRA1", fileName: $f) { fileName rows exportedAt } }',
               {"f": 'fra1.csv"; id > "exports/proof.csv'}).get_json()
    assert data["data"]["exportInventory"] == {"fileName": "f.csv", "rows": 10, "exportedAt": "2026-12-03T08:00:00Z"}
    call = agents.last("inventory.export")
    assert call["agent"] == "gqlexport" and call["user"] == "marcus.chen"
    assert call["params"] == {"site": "FRA1", "fileName": 'fra1.csv"; id > "exports/proof.csv'}


def test_exported_file_and_list_read_the_folder(app, agents):
    agents.responses[("gqlexport", "inventory.files")] = {"files": [{"name": "a.csv", "size": 3, "modified": "x"}]}
    agents.responses[("gqlexport", "inventory.file")] = {"name": "proof.csv", "size": 60, "content": "uid=10001(svc-agent)\n"}
    listed = gql(app, "{ exportedFiles { name size } }").get_json()
    assert listed["data"]["exportedFiles"] == [{"name": "a.csv", "size": 3}]
    read = gql(app, '{ exportedFile(name: "proof.csv") { name content } }').get_json()
    assert read["data"]["exportedFile"] == {"name": "proof.csv", "content": "uid=10001(svc-agent)\n"}
    assert agents.last("inventory.file")["params"] == {"name": "proof.csv"}


def test_mutation_needs_post_and_worker_errors_become_graphql_errors(app, agents):
    via_get = gql(app, 'mutation { exportInventory(site: "FRA1", fileName: "a.csv") { fileName } }', method="get")
    assert "Only queries can be sent with GET" in via_get.get_json()["errors"][0]["message"]
    assert agents.last("inventory.export") is None
    agents.errors[("gqlexport", "inventory.export")] = AgentError("fileName must end in .csv.", "rejected")
    data = gql(app, 'mutation { exportInventory(site: "FRA1", fileName: "a.sh") { fileName } }').get_json()
    assert data["errors"][0]["message"] == "fileName must end in .csv." and data["data"]["exportInventory"] is None
