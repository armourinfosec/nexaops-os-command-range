"""Lab 57 fields: jobs, saveJobNotes and runJob (environment overrides) reach jobs-gql-01."""
from nexaops.agents import AgentError
from nexaops.apikeys import api_key_for


def gql(app, query, variables=None, user="marcus.chen"):
    with app.app_context():
        headers = {"Authorization": f"Bearer {api_key_for(user)}"}
    return app.test_client().post("/graphql", json={"query": query, "variables": variables or {}}, headers=headers)


RUN = """mutation ($input: JobRunInput!) { runJob(input: $input) { job exitCode durationMs overrides runner output } }"""


def test_jobs_lists_settings_notes_and_last_run(app, agents):
    agents.responses[("gqljobs", "jobs.list")] = {"runner": "jobs-gql-01", "jobs": [
        {"id": "disk-report", "name": "Disk usage report", "description": "Sizes of the data directories.",
         "settings": ["NXO_JOB_DEPTH=1", "NXO_JOB_FORMAT=text"], "notes": "Run monthly.",
         "last_run": {"started_at": "2026-12-03T10:00:00Z", "exit_code": 0, "duration_ms": 12,
                      "overrides": ["NXO_JOB_FORMAT"], "started_by": "marcus.chen"}},
        {"id": "log-digest", "name": "Log digest", "description": "", "settings": [], "notes": "", "last_run": None}]}
    data = gql(app, "{ jobs { id name settings notes lastRun { exitCode overrides startedBy } } }").get_json()
    assert data["data"]["jobs"][0] == {"id": "disk-report", "name": "Disk usage report",
                                       "settings": ["NXO_JOB_DEPTH=1", "NXO_JOB_FORMAT=text"], "notes": "Run monthly.",
                                       "lastRun": {"exitCode": 0, "overrides": ["NXO_JOB_FORMAT"],
                                                   "startedBy": "marcus.chen"}}
    assert data["data"]["jobs"][1]["lastRun"] is None


def test_notes_are_forwarded_as_written(app, agents):
    agents.responses[("gqljobs", "jobs.notes")] = lambda p: {"job": p["job"], "saved": True,
                                                             "path": f"jobs/{p['job']}/notes.txt", "size": 7,
                                                             "updated_at": "2026-12-03T10:00:00Z"}
    notes = "whoami\n$(id) `x` 'quoted'"
    data = gql(app, "mutation ($n: String!) { saveJobNotes(job: \"disk-report\", notes: $n) { job saved path } }",
               {"n": notes}).get_json()
    assert data == {"data": {"saveJobNotes": {"job": "disk-report", "saved": True, "path": "jobs/disk-report/notes.txt"}}}
    assert agents.last("jobs.notes")["params"] == {"job": "disk-report", "notes": notes}


def test_run_job_passes_the_overrides(app, agents):
    agents.responses[("gqljobs", "jobs.run")] = lambda p: {"job": p["job"], "exit_code": 0, "duration_ms": 30,
                                                           "overrides": sorted(e["name"] for e in p["env"]),
                                                           "runner": "jobs-gql-01",
                                                           "output": ["svc-agent", "== Disk usage report =="]}
    env = [{"name": "BASH_ENV", "value": "jobs/disk-report/notes.txt"}, {"name": "NXO_JOB_DEPTH", "value": "2"}]
    data = gql(app, RUN, {"input": {"job": "disk-report", "env": env}}).get_json()
    assert data["data"]["runJob"]["output"] == ["svc-agent", "== Disk usage report =="]
    assert data["data"]["runJob"]["overrides"] == ["BASH_ENV", "NXO_JOB_DEPTH"]
    call = agents.last("jobs.run")
    assert call["agent"] == "gqljobs" and call["user"] == "marcus.chen"
    assert call["params"] == {"job": "disk-report", "env": env}
    plain = gql(app, 'mutation { runJob(input: {job: "log-digest"}) { job exitCode } }').get_json()
    assert plain["data"]["runJob"]["job"] == "log-digest" and agents.last("jobs.run")["params"]["env"] == []


def test_runner_refusals_become_graphql_errors(app, agents):
    agents.errors[("gqljobs", "jobs.run")] = AgentError(
        "Overrides may not change PATH, LD_*, IFS, ENV, PS4, SHELLOPTS, BASHOPTS or PROMPT_COMMAND: they change "
        "how the job finds and runs programs.", "rejected")
    data = gql(app, RUN, {"input": {"job": "disk-report", "env": [{"name": "PATH", "value": "x"}]}}).get_json()
    assert data["data"] is None and data["errors"][0]["message"].startswith("Overrides may not change PATH")
    missing = gql(app, 'mutation { runJob(input: {env: []}) { job } }').get_json()
    assert "job" in missing["errors"][0]["message"] and "required" in missing["errors"][0]["message"]
