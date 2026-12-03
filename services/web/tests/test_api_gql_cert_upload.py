"""Lab 56 fields: certificates and uploadCertificate (a GraphQL multipart upload) through certs-gql-01."""
import base64
import io
import json

from nexaops.agents import AgentError
from nexaops.apikeys import api_key_for

PEM = b"-----BEGIN CERTIFICATE-----\nMIICJjCCAcugAwIBAgIUAWjvH2+XzPI1\n-----END CERTIFICATE-----\n"
UPLOAD = "mutation ($file: Upload!, $label: String) { uploadCertificate(file: $file, label: $label) { name subject } }"
STORED = {"name": "edge.pem", "label": "Edge", "type": "PEM certificate", "subject": "CN=edge-gw-01.nexaops.internal",
          "not_after": "Nov 20 10:00:00 2027 GMT", "fingerprint": "05:4F", "uploaded_by": "marcus.chen",
          "uploaded_at": "2026-12-03T10:00:00Z"}


def headers(app):
    with app.app_context():
        return {"Authorization": f"Bearer {api_key_for('marcus.chen')}"}


def gql(app, query, variables=None):
    return app.test_client().post("/graphql", json={"query": query, "variables": variables or {}}, headers=headers(app))


def upload(app, filename, content=PEM, label="Edge", query=UPLOAD, mapping=None):
    operations = {"query": query, "variables": {"file": None, "label": label}}
    data = {"operations": json.dumps(operations), "map": json.dumps(mapping or {"0": ["variables.file"]}),
            "0": (io.BytesIO(content), filename, "application/x-pem-file")}
    return app.test_client().post("/graphql", data=data, content_type="multipart/form-data", headers=headers(app))


def test_certificates_are_listed(app, agents):
    agents.responses[("gqlcerts", "certs.list")] = {"certificates": [STORED]}
    data = gql(app, "{ certificates { name label type subject notAfter fingerprint uploadedBy uploadedAt } }").get_json()
    assert data == {"data": {"certificates": [{
        "name": "edge.pem", "label": "Edge", "type": "PEM certificate", "subject": "CN=edge-gw-01.nexaops.internal",
        "notAfter": "Nov 20 10:00:00 2027 GMT", "fingerprint": "05:4F", "uploadedBy": "marcus.chen",
        "uploadedAt": "2026-12-03T10:00:00Z"}]}}
    assert agents.last("certs.list")["agent"] == "gqlcerts"


def test_a_multipart_upload_sends_the_file_name_and_content(app, agents):
    agents.responses[("gqlcerts", "certs.upload")] = dict(STORED)
    data = upload(app, "edge.pem").get_json()
    assert data == {"data": {"uploadCertificate": {"name": "edge.pem", "subject": "CN=edge-gw-01.nexaops.internal"}}}
    call = agents.last("certs.upload")
    assert call["agent"] == "gqlcerts" and call["user"] == "marcus.chen"
    assert call["params"] == {"name": "edge.pem", "label": "Edge", "content_b64": base64.b64encode(PEM).decode()}


def test_the_part_file_name_is_not_screened_but_values_are(app, agents):
    agents.responses[("gqlcerts", "certs.upload")] = dict(STORED)
    name = "a'$(whoami)'.crt"
    assert "errors" not in upload(app, name).get_json()
    assert agents.last("certs.upload")["params"]["name"] == name
    for label in ("x;id", "$(id)", "a'b", "a\nb"):
        refused = upload(app, "edge.pem", label=label)
        assert refused.status_code == 400
        assert refused.get_json()["errors"][0]["message"].startswith("Request screening: a value given to uploadCertificate")
    literal = ('mutation ($file: Upload!) { uploadCertificate(file: $file, label: "x;id") { name } }')
    assert upload(app, "edge.pem", query=literal).status_code == 400
    batch = app.test_client().post("/graphql", headers=headers(app), json=[
        {"query": "{ me { username } }"},
        {"query": UPLOAD, "variables": {"file": {"filename": "edge.pem", "content": "x"}, "label": "a|b"}}])
    assert batch.status_code == 400 and "Request screening" in batch.get_json()["errors"][0]["message"]
    assert gql(app, 'query { me { username } }').status_code == 200        # other fields are not screened


def test_upload_checks(app, agents):
    def message(response):
        return response.get_json()["errors"][0]["message"]

    for name in ("edge.txt", "dir/edge.pem", "x" * 97 + ".pem"):
        assert message(upload(app, name)).startswith("The file must be a .crt or .pem certificate"), name
    assert message(upload(app, "edge.pem", content=b"MIIC")) == "The file is not PEM encoded (it must start with -----BEGIN)."
    assert message(upload(app, "edge.pem", content=b"-----BEGIN" + b"A" * 70000)) == "A certificate file is at most 64 KB."
    variables = {"file": {"filename": "edge.pem", "content": "-----BEGIN"}}
    assert message(gql(app, UPLOAD, variables)).startswith("file must be a file part of a multipart/form-data request")
    assert "file part of a multipart request" in message(gql(app, 'mutation { uploadCertificate(file: "x") { name } }'))
    missing = upload(app, "edge.pem", mapping={"1": ["variables.file"]})
    assert missing.status_code == 400 and "file part" in missing.get_json()["errors"][0]["message"]
    assert agents.last("certs.upload") is None


def test_store_errors_come_back_as_graphql_errors(app, agents):
    agents.errors[("gqlcerts", "certs.upload")] = AgentError(
        "a'$(whoami)'.crt is not a PEM certificate (file: cannot open `certs/asvc-agent.crt' (No such file or "
        "directory)).", "rejected")
    data = upload(app, "a'$(whoami)'.crt").get_json()
    assert data["data"] is None and "certs/asvc-agent.crt" in data["errors"][0]["message"]
    no_key = app.test_client().post("/graphql", json={"query": "{ certificates { name } }"})
    assert no_key.status_code == 401
