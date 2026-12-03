"""Lab 60: exportJobs / createExportJob on /graphql (administrators only) and GET /api/v2/exports(/{file})."""
from nexaops.agents import AgentError
from nexaops.apikeys import api_key_for

ADMIN_ONLY = "Export jobs are an administrator feature."


def headers(app, username):
    with app.app_context():
        return {"Authorization": f"Bearer {api_key_for(username)}"}


def gql(app, query, variables=None, username="dana.whitfield"):
    return app.test_client().post("/graphql", json={"query": query, "variables": variables or {}},
                                  headers=headers(app, username))


CREATE = "mutation($i: ExportJobInput!) { createExportJob(input: $i) { id status } }"


def test_operators_are_refused(app, agents):
    for query in ("{ exportJobs { id } }", 'mutation { createExportJob(input: {format: CSV, fileName: "a.csv"}) { id } }'):
        data = gql(app, query, username="marcus.chen").get_json()
        assert data["errors"][0]["message"] == ADMIN_ONLY, data
    assert agents.last("exports.jobs") is None and agents.last("exports.create") is None
    for path in ("/api/v2/exports", "/api/v2/exports/a.csv"):
        response = app.test_client().get(path, headers=headers(app, "marcus.chen"))
        assert response.status_code == 403 and response.get_json()["error"]["message"] == ADMIN_ONLY


def test_create_forwards_format_and_file_name_and_answers_only_id_and_status(app, agents):
    agents.responses[("gqlexports", "exports.create")] = {"id": "EXJ-3104", "status": "completed"}
    name = "a.csv;cat conf/export-signing.key>exports/k.csv"
    data = gql(app, CREATE, {"i": {"format": "CSV", "fileName": name}}).get_json()
    assert data == {"data": {"createExportJob": {"id": "EXJ-3104", "status": "completed"}}}
    call = agents.last("exports.create")
    assert call["agent"] == "gqlexports" and call["user"] == "dana.whitfield"
    assert call["params"] == {"format": "csv", "fileName": name}


def test_export_jobs_list_with_download_paths(app, agents):
    agents.responses[("gqlexports", "exports.jobs")] = {"jobs": [
        {"id": "EXJ-3103", "format": "csv", "fileName": "audit-2026-11.csv", "status": "completed",
         "createdBy": "dana.whitfield", "createdAt": "2026-11-29T10:02:14Z"},
        {"id": "EXJ-3104", "format": "json", "fileName": "x.json", "status": "failed",
         "createdBy": "dana.whitfield", "createdAt": "2026-12-03T10:00:00Z"}]}
    jobs = gql(app, "{ exportJobs { id format fileName status download } }").get_json()["data"]["exportJobs"]
    assert jobs == [{"id": "EXJ-3103", "format": "CSV", "fileName": "audit-2026-11.csv", "status": "completed",
                     "download": "/api/v2/exports/audit-2026-11.csv"},
                    {"id": "EXJ-3104", "format": "JSON", "fileName": "x.json", "status": "failed", "download": None}]


def test_worker_rules_become_graphql_errors(app, agents):
    agents.errors[("gqlexports", "exports.create")] = AgentError("fileName must end in .csv for a csv export.", "rejected")
    data = gql(app, CREATE, {"i": {"format": "CSV", "fileName": "a.sh"}}).get_json()
    assert data["errors"][0]["message"] == "fileName must end in .csv for a csv export."
    assert "does not exist in 'ExportFormat' enum" in gql(app, CREATE, {"i": {"format": "XML", "fileName": "a.xml"}}).get_json()["errors"][0]["message"]


def test_rest_lists_and_serves_export_files(app, agents):
    client = app.test_client()
    agents.responses[("gqlexports", "exports.files")] = {"files": [{"name": "k.csv", "size": 29, "modified": "x"}]}
    listed = client.get("/api/v2/exports", headers=headers(app, "dana.whitfield"))
    assert listed.status_code == 200 and listed.get_json()["files"][0]["name"] == "k.csv"
    agents.responses[("gqlexports", "exports.fetch")] = {"name": "k.csv", "size": 29, "content": "exs-0123\n"}
    got = client.get("/api/v2/exports/k.csv", headers=headers(app, "dana.whitfield"))
    assert got.status_code == 200 and got.data == b"exs-0123\n" and got.mimetype == "text/csv"
    assert "attachment" in got.headers["Content-Disposition"]
    assert agents.last("exports.fetch")["params"] == {"name": "k.csv"}
    agents.errors[("gqlexports", "exports.fetch")] = AgentError("Export file not found.", "rejected")
    missing = client.get("/api/v2/exports/none.csv", headers=headers(app, "dana.whitfield"))
    assert missing.status_code == 404 and missing.get_json()["error"]["message"] == "Export file not found."


def test_documented_in_the_v2_reference(app):
    spec = app.test_client().get("/api/openapi.json").get_json()["paths"]
    assert spec["/v2/exports"]["get"]["tags"] == ["Administration"]
    assert "Administrators only" in spec["/v2/exports/{file}"]["get"]["description"]
