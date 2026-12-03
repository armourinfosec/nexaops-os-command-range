"""Lab 43 routes: /api/v2/reports/schedules and /exports (documented), the undocumented PATCH that takes a JSON merge
patch, and the ops console's runReportSchedule mutation."""
import pytest

from nexaops.agents import AgentError
from nexaops.apikeys import api_key_for

PAYLOAD = "a.tar.gz -C ../reports . ; cat ../conf/delivery.key > key.txt ; #.tar.gz"
ITEM = {"id": "RS-2041", "name": "Weekly capacity", "report": "capacity", "cron": "Mon 06:00 UTC",
        "archiveName": "weekly-capacity.tar.gz", "owner": "marcus.chen",
        "lastRun": {"at": "2026-12-01T06:00:04Z", "status": "ok", "by": "scheduler"}}
MERGE = "application/merge-patch+json"


@pytest.fixture()
def headers(app, agents):
    agents.responses[("apisched", "schedules.list")] = {"items": [ITEM]}
    agents.responses[("apisched", "schedules.update")] = lambda params: {**ITEM, **params, "updatedBy": "marcus.chen"}
    with app.app_context():
        return {"Authorization": f"Bearer {api_key_for('marcus.chen')}"}


def test_list_and_get(app, agents, headers):
    client = app.test_client()
    listed = client.get("/api/v2/reports/schedules", headers=headers).get_json()
    assert listed == {"items": [ITEM], "count": 1}
    assert client.get("/api/v2/reports/schedules/rs-2041", headers=headers).get_json()["archiveName"] == \
        "weekly-capacity.tar.gz"
    assert client.get("/api/v2/reports/schedules/RS-7", headers=headers).status_code == 404
    assert client.get("/api/v2/reports/schedules").status_code == 401


def test_options_shows_the_patch_the_reference_does_not_list(app, headers):
    client = app.test_client()
    allowed = client.options("/api/v2/reports/schedules/RS-2041")
    assert allowed.status_code == 200
    assert {m.strip() for m in allowed.headers["Allow"].split(",")} == {"GET", "HEAD", "OPTIONS", "PATCH"}
    paths = client.get("/api/openapi.json").get_json()["paths"]
    assert set(paths["/v2/reports/schedules/{id}"]) == {"get"}
    assert "runReportSchedule" in paths["/v2/reports/schedules"]["get"]["description"]
    assert set(paths["/v2/reports/exports/{file}"]) == {"get"}


def test_patch_takes_only_a_merge_patch_and_forwards_it(app, agents, headers):
    client = app.test_client()
    as_json = client.patch("/api/v2/reports/schedules/RS-2041", json={"archiveName": PAYLOAD}, headers=headers)
    assert as_json.status_code == 415 and MERGE in as_json.get_json()["error"]["message"]
    assert agents.last("schedules.update") is None
    stored = client.patch("/api/v2/reports/schedules/RS-2041", data='{"archiveName": "%s"}' % PAYLOAD,
                          content_type=MERGE, headers=headers)
    assert stored.status_code == 200 and stored.get_json()["archiveName"] == PAYLOAD
    call = agents.last("schedules.update")
    assert call["agent"] == "apisched" and call["user"] == "marcus.chen"
    assert call["params"] == {"id": "RS-2041", "archiveName": PAYLOAD}
    for body, status in (('{"owner": "x"}', 422), ('{"archiveName": null}', 422), ("[1]", 400), ("{", 400),
                         ('{"archiveName": 5}', 422)):
        assert client.patch("/api/v2/reports/schedules/RS-2041", data=body, content_type=MERGE,
                            headers=headers).status_code == status, body
    agents.errors[("apisched", "schedules.update")] = AgentError(
        "archiveName must end in .tar.gz (120 characters at most).", "rejected")
    refused = client.patch("/api/v2/reports/schedules/RS-2041", data='{"archiveName": "x.zip"}', content_type=MERGE,
                           headers=headers)
    assert refused.status_code == 400 and "must end in .tar.gz" in refused.get_json()["error"]["message"]


def test_exports_list_and_download(app, agents, headers):
    agents.responses[("apisched", "exports.list")] = {"files": [{"file": "key.txt", "size": 29, "modified": "x"}]}
    agents.responses[("apisched", "exports.get")] = {"file": "key.txt", "content_b64": "cmRrLTEyMwo=", "size": 8}
    client = app.test_client()
    assert client.get("/api/v2/reports/exports", headers=headers).get_json()["files"][0]["file"] == "key.txt"
    got = client.get("/api/v2/reports/exports/key.txt", headers=headers)
    assert got.status_code == 200 and got.data == b"rdk-123\n"
    assert agents.last("exports.get")["params"] == {"file": "key.txt"}
    agents.errors[("apisched", "exports.get")] = AgentError("Export file not found.", "rejected")
    assert client.get("/api/v2/reports/exports/nope.txt", headers=headers).status_code == 404


def test_run_report_schedule_mutation(app, agents, headers):
    agents.responses[("apisched", "schedules.run")] = {"id": "RS-2041", "status": "ok",
                                                       "archiveName": "weekly-capacity.tar.gz",
                                                       "finishedAt": "2026-12-03T10:00:00Z"}
    client = app.test_client()
    data = client.post("/graphql", json={"query": 'mutation { runReportSchedule(id: "RS-2041") { id status '
                                                  "archiveName finishedAt } }"}, headers=headers).get_json()
    assert data["data"]["runReportSchedule"] == {"id": "RS-2041", "status": "ok",
                                                 "archiveName": "weekly-capacity.tar.gz",
                                                 "finishedAt": "2026-12-03T10:00:00Z"}
    assert agents.last("schedules.run")["params"] == {"id": "RS-2041"}
    agents.errors[("apisched", "schedules.run")] = AgentError("Unknown report schedule.", "rejected")
    failed = client.post("/graphql", json={"query": 'mutation { runReportSchedule(id: "RS-1") { status } }'},
                         headers=headers).get_json()
    assert failed["errors"][0]["message"] == "Unknown report schedule."
