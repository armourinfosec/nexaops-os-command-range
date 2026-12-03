"""Lab 62: renderConfigTemplate(documentId, host) on /graphql sends a file library document's name and text to
templates-gql-01."""
from nexaops import library
from nexaops.apikeys import api_key_for

QUERY = "query($d: ID!, $h: String!) { renderConfigTemplate(documentId: $d, host: $h) { documentId template host output exitCode } }"
NAME = "t$(cd conf&&cat template-signing.key).tmpl"


def gql(app, query, variables=None):
    with app.app_context():
        headers = {"Authorization": f"Bearer {api_key_for('marcus.chen')}"}
    return app.test_client().post("/graphql", json={"query": query, "variables": variables or {}}, headers=headers)


def upload(app, folder, name, data):
    with app.app_context():
        return library.save(folder, name, data, "marcus.chen")


def test_in_the_schema_with_a_description_that_names_the_library(app):
    fields = gql(app, '{ __type(name: "Query") { fields { name description } } }').get_json()
    field = next(f for f in fields["data"]["__type"]["fields"] if f["name"] == "renderConfigTemplate")
    assert "file library" in field["description"] and "{{host}}" in field["description"]


def test_the_library_name_and_text_reach_the_worker(app, agents):
    doc = upload(app, "Operations", NAME, b"server_name {{fqdn}};\n")
    agents.responses[("gqltemplates", "templates.render")] = {
        "template": NAME, "output": "sed: templates/ttpk-1.tmpl: No such file or directory\n", "exitCode": 1}
    data = gql(app, QUERY, {"d": str(doc), "h": "APP-01"}).get_json()
    assert data["data"]["renderConfigTemplate"] == {"documentId": str(doc), "template": NAME, "host": "app-01",
                                                    "output": "sed: templates/ttpk-1.tmpl: No such file or directory\n",
                                                    "exitCode": 1}
    call = agents.last("templates.render")
    assert call["agent"] == "gqltemplates" and call["user"] == "marcus.chen"
    assert call["params"] == {"documentId": str(doc), "name": NAME, "content": "server_name {{fqdn}};\n",
                              "host": "app-01", "fqdn": "app-01.nexaops.internal", "site": "FRA1"}


def test_documents_hosts_and_content_are_checked_first(app, agents):
    media = upload(app, "Media", "a.tmpl", b"x")
    binary = upload(app, "Network", "b.tmpl", b"\xff\xfe\x00")
    good = upload(app, "Network", "c.tmpl", b"x")
    for variables, message in (({"d": "999999", "h": "app-01"}, "Unknown template"),
                               ({"d": "abc", "h": "app-01"}, "Unknown template"),
                               ({"d": str(media), "h": "app-01"}, "Unknown template"),
                               ({"d": str(good), "h": "nope-99"}, "Unknown host."),
                               ({"d": str(binary), "h": "app-01"}, "not a text template")):
        data = gql(app, QUERY, variables).get_json()
        assert message in data["errors"][0]["message"], (variables, data)
    assert agents.last("templates.render") is None
