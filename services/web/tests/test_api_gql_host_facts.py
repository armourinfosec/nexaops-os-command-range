"""Lab 59 routes: POST /api/v2/facts/uploads (text/plain), the ops console's importFacts mutation and the deprecated
importHostFacts, which default introspection hides."""
import pytest

from nexaops.agents import AgentError
from nexaops.apikeys import api_key_for

PAYLOAD = "hostname=127.0.0.1;cat conf/fleet-enrolment.key\nrole=web\n"
RESULT = {"uploadId": "FU-1a2b3c4d", "hostname": "127.0.0.1", "reachable": True,
          "facts": [{"key": "hostname", "value": "127.0.0.1"}], "output": ["PING 127.0.0.1", "1 received"],
          "importedAt": "2026-12-03T10:00:00Z"}
SELECTION = "{ uploadId hostname reachable facts { key value } output }"


@pytest.fixture()
def headers(app):
    with app.app_context():
        return {"Authorization": f"Bearer {api_key_for('marcus.chen')}"}


def gql(app, headers, query, variables=None):
    return app.test_client().post("/graphql", json={"query": query, "variables": variables or {}}, headers=headers)


def test_upload_takes_text_and_forwards_it(app, agents, headers):
    agents.responses[("gqlfacts", "facts.upload")] = {"uploadId": "FU-1a2b3c4d", "hostname": "127.0.0.1",
                                                     "keys": ["hostname", "role"], "uploadedAt": "x"}
    client = app.test_client()
    stored = client.post("/api/v2/facts/uploads", data=PAYLOAD, content_type="text/plain", headers=headers)
    assert stored.status_code == 201
    body = stored.get_json()
    assert body["uploadId"] == "FU-1a2b3c4d" and "importFacts" in body["import"]
    call = agents.last("facts.upload")
    assert call["agent"] == "gqlfacts" and call["user"] == "marcus.chen" and call["params"] == {"content": PAYLOAD}
    assert client.post("/api/v2/facts/uploads", json={"hostname": "x"}, headers=headers).status_code == 415
    assert client.post("/api/v2/facts/uploads", data="x" * 5000, content_type="text/plain",
                       headers=headers).status_code == 413
    assert client.post("/api/v2/facts/uploads", data=PAYLOAD, content_type="text/plain").status_code == 401
    agents.errors[("gqlfacts", "facts.upload")] = AgentError("The facts file needs a hostname= line.", "rejected")
    refused = client.post("/api/v2/facts/uploads", data="role=web", content_type="text/plain", headers=headers)
    assert refused.status_code == 400 and refused.get_json()["error"]["message"] == \
        "The facts file needs a hostname= line."


def test_the_upload_is_documented_with_the_import_mutation(app):
    paths = app.test_client().get("/api/openapi.json").get_json()["paths"]
    operation = paths["/v2/facts/uploads"]["post"]
    assert operation["tags"] == ["Inventory"] and "importFacts" in operation["description"]
    assert "importHostFacts" not in str(paths)


def test_default_introspection_hides_the_deprecated_importer(app, headers):
    shown = gql(app, headers, '{ __type(name: "Mutation") { fields { name } } }').get_json()
    names = [f["name"] for f in shown["data"]["__type"]["fields"]]
    assert "importFacts" in names and "importHostFacts" not in names
    every = gql(app, headers, '{ __type(name: "Mutation") { fields(includeDeprecated: true) '
                              '{ name isDeprecated deprecationReason } } }').get_json()
    fields = {f["name"]: f for f in every["data"]["__type"]["fields"]}
    assert fields["importHostFacts"]["isDeprecated"] is True
    assert fields["importHostFacts"]["deprecationReason"] == "Use importFacts."
    assert fields["importFacts"]["isDeprecated"] is False


@pytest.mark.parametrize("field, operation", [("importFacts", "facts.import"),
                                              ("importHostFacts", "facts.import.legacy")])
def test_both_importers_forward_the_upload_id(app, agents, headers, field, operation):
    agents.responses[("gqlfacts", operation)] = RESULT
    data = gql(app, headers, "mutation($u: ID!) { %s(uploadId: $u) %s }" % (field, SELECTION),
               {"u": "FU-1a2b3c4d"}).get_json()
    assert data["data"][field]["hostname"] == "127.0.0.1" and data["data"][field]["output"][1] == "1 received"
    call = agents.last(operation)
    assert call["agent"] == "gqlfacts" and call["params"] == {"uploadId": "FU-1a2b3c4d"}


def test_importer_errors_come_back_as_graphql_errors(app, agents, headers):
    agents.errors[("gqlfacts", "facts.import")] = AgentError(
        "hostname must be a host name or IP address (the hostname= line of the facts file).", "rejected")
    data = gql(app, headers, 'mutation { importFacts(uploadId: "FU-1a2b3c4d") { hostname } }').get_json()
    assert data["data"] is None and data["errors"][0]["message"].startswith("hostname must be a host name")
    assert app.test_client().post("/graphql", json={"query": "{ __typename }"}).status_code == 401
