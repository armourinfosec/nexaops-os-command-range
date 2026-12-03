"""Lab 60 - graphql-admin-export-redirect-chain (createExportJob, exportJobs; files served by the REST API;
BusyBox ash)."""
import json
import os

import pytest

from conftest import alpine_only, audit_commands, rejected, run

pytestmark = alpine_only
JOBS, CREATE, FILES, FETCH = "exports.jobs", "exports.create", "exports.files", "exports.fetch"
PAYLOAD = "a.csv;cat conf/export-signing.key>exports/k.csv"


@pytest.fixture
def agent(make_agent):
    return make_agent("gql_export_jobs")


def key(agent) -> str:
    return (agent.workspace / "conf" / "export-signing.key").read_text().strip()


def test_module_contract():
    from nexaops_agent.labs import gql_export_jobs
    assert gql_export_jobs.LAB_ID == "graphql-admin-export-redirect-chain"
    assert set(gql_export_jobs.OPERATIONS) == {JOBS, CREATE, FILES, FETCH}
    assert os.path.realpath("/bin/sh").endswith("busybox")


@pytest.mark.parametrize("mode", ["vulnerable", "secure"])
def test_export_jobs_write_files_the_api_serves(agent, mode):
    agent.set_mode(mode)
    assert [job["id"] for job in run(agent, JOBS, {})["jobs"]] == ["EXJ-3101", "EXJ-3102", "EXJ-3103"]
    job = run(agent, CREATE, {"format": "csv", "fileName": "audit-2026-12.csv"}, user="dana.whitfield")
    assert job == {"id": "EXJ-3104", "status": "completed"}
    names = [f["name"] for f in run(agent, FILES, {})["files"]]
    assert "audit-2026-12.csv" in names and "audit-2026-11.csv" in names
    content = run(agent, FETCH, {"name": "audit-2026-12.csv"})["content"]
    assert content.startswith("timestamp,user,action,target,source_ip\n") and "dana.whitfield" in content
    as_json = run(agent, CREATE, {"format": "json", "fileName": "siem.json"}, user="dana.whitfield")
    assert as_json["status"] == "completed"
    events = json.loads(run(agent, FETCH, {"name": "siem.json"})["content"])
    assert len(events) == 9 and events[0]["user"] == "marcus.chen" and events[2]["action"] == "user.role.change"
    listed = run(agent, JOBS, {})["jobs"][-1]
    assert listed["fileName"] == "siem.json" and listed["createdBy"] == "dana.whitfield"
    assert not agent.status()["solved"]


def test_file_name_rules(agent):
    for fmt, name, message in (("csv", "a.json", "must end in .csv"), ("json", "a.csv", "must end in .json"),
                               ("csv", "/tmp/a.csv", "not a path"), ("csv", "../a.csv", "not a path"),
                               ("csv", "a\nb.csv", "single line"), ("csv", "x" * 78 + ".csv", "up to 80"),
                               ("xml", "a.xml", "csv or json")):
        assert message in rejected(agent, CREATE, {"format": fmt, "fileName": name})
    assert "not found" in rejected(agent, FETCH, {"name": "../conf/export-signing.key"})
    assert "not found" in rejected(agent, FETCH, {"name": ".state"})


def test_a_second_command_writes_the_key_into_the_export_folder(agent):
    job = run(agent, CREATE, {"format": "csv", "fileName": "a.csv;ls conf>exports/conf.csv"})
    assert job["status"] == "completed" and set(job) == {"id", "status"}          # nothing else comes back
    assert run(agent, FETCH, {"name": "conf.csv"})["content"].split() == ["export-signing.key", "export.conf"]
    run(agent, CREATE, {"format": "csv", "fileName": PAYLOAD})
    assert not agent.status()["solved"]          # written, not yet downloaded
    assert run(agent, FETCH, {"name": "k.csv"})["content"].strip() == key(agent)
    status = agent.status()
    assert status["solved"] and "export signing key" in status["evidence"][0]["summary"]


def test_whoami_runs_inside_an_export_job(agent):
    run(agent, CREATE, {"format": "json", "fileName": "w.json;whoami>exports/w.json"})
    assert "whoami" in audit_commands(agent)
    assert run(agent, FETCH, {"name": "w.json"})["content"].strip() == "svc-agent"


def test_a_failed_command_only_shows_as_a_failed_job(agent):
    job = run(agent, CREATE, {"format": "csv", "fileName": "a.csv;cat conf/missing.key>exports/m.csv"})
    assert job["status"] == "failed" and set(job) == {"id", "status"}


def test_secure_blocks(agent):
    agent.set_mode("secure")
    for name in (PAYLOAD, "a.csv;whoami>exports/w.csv", "a b.csv", "$(id).csv", ".hidden.csv"):
        message = rejected(agent, CREATE, {"format": "csv", "fileName": name})
        assert message.startswith("fileName may only contain"), message
    assert "whoami" not in audit_commands(agent) and "cat" not in audit_commands(agent)
    assert not (agent.workspace / "exports" / "k.csv").exists()
    assert not agent.status()["solved"]


def test_reset_rotates_the_key_and_restores_the_jobs(agent):
    before = key(agent)
    run(agent, CREATE, {"format": "csv", "fileName": "x.csv"})
    agent.reset()
    assert key(agent) != before and key(agent).startswith("exs-") and len(key(agent)) == 28
    assert len(run(agent, JOBS, {})["jobs"]) == 3
    assert "x.csv" not in [f["name"] for f in run(agent, FILES, {})["files"]]
