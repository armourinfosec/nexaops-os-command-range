"""Lab 60 graphql-admin-export-redirect-chain, end to end through the NexaOps port (the gateway).

Checks the way in (the export jobs are in the schema but refuse the operator, in GraphQL and on the Automation
API; the administrator's key from My account works), the file name rules and the blind job replies, runs the
walkthrough's solution script — a second command in an export job's file name writes the signing key into the
export folder, the Automation API serves it — and waits for the solve. Then runs the script against the secure
build, where it must fail without solving, checks that exports still work, and leaves the lab reset in
vulnerable mode.
"""
from __future__ import annotations

import json
import re

from conftest import run_solution, secure_then_restore

LAB = "graphql-admin-export-redirect-chain"
ADMIN_ONLY = "Export jobs are an administrator feature."
CREATE = "mutation($i: ExportJobInput!) { createExportJob(input: $i) { id status } }"


def create(api, fmt: str, name: str):
    return api.graphql(CREATE, {"i": {"format": fmt, "fileName": name}}).json()


def test_lab60_graphql_admin_export_redirect_chain(api, admin_api, academy):
    academy.fresh(LAB)
    state = academy.status(LAB)
    assert state["deployed"] is True and state["agent_online"] is True

    # The way in: the schema shows the jobs to everyone; only administrators may use them.
    schema = api.graphql('{ __type(name: "Mutation") { fields { name description } } }').json()
    field = next(f for f in schema["data"]["__type"]["fields"] if f["name"] == "createExportJob")
    assert "Administrators only" in field["description"] and "Automation API" in field["description"]
    assert api.graphql("{ exportJobs { id } }").json()["errors"][0]["message"] == ADMIN_ONLY
    assert create(api, "CSV", "a.csv")["errors"][0]["message"] == ADMIN_ONLY
    for path in ("/api/v2/exports", "/api/v2/exports/audit-2026-11.csv"):
        denied = api.get(path)
        assert denied.status_code == 403 and denied.json()["error"]["message"] == ADMIN_ONLY
    spec = api.get("/api/openapi.json", auth=False).json()["paths"]
    assert spec["/v2/exports/{file}"]["get"]["tags"] == ["Administration"]

    jobs = admin_api.graphql("{ exportJobs { id format fileName status download } }").json()["data"]["exportJobs"]
    assert [job["id"] for job in jobs] == ["EXJ-3101", "EXJ-3102", "EXJ-3103"]
    assert jobs[2]["download"] == "/api/v2/exports/audit-2026-11.csv"

    # A job answers with an id and a status only; the file is on the Automation API.
    job = create(admin_api, "JSON", "siem-e2e.json")
    assert job == {"data": {"createExportJob": {"id": "EXJ-3104", "status": "completed"}}}, job
    events = admin_api.get("/api/v2/exports/siem-e2e.json")
    assert events.status_code == 200 and json.loads(events.text)[0]["user"] == "marcus.chen"
    names = [f["name"] for f in admin_api.get("/api/v2/exports").json()["files"]]
    assert "siem-e2e.json" in names and "audit-2026-10.csv" in names

    # The file name rules: the format's suffix, no leading / and no .. — and failures are one word.
    for fmt, name, message in (("CSV", "a.json", "must end in .csv"), ("CSV", "/tmp/a.csv", "not a path"),
                               ("CSV", "../a.csv", "not a path"), ("CSV", "x" * 80 + ".csv", "up to 80")):
        assert message in create(admin_api, fmt, name)["errors"][0]["message"]
    failed = create(admin_api, "CSV", "a.csv;cat conf/none.key>exports/n.csv")["data"]["createExportJob"]
    assert failed["status"] == "failed" and set(failed) == {"id", "status"}
    assert not academy.status(LAB)["agent_solved"]

    proc = run_solution(LAB)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert re.search(r"export signing key: exs-[0-9a-f]{24}", proc.stdout), proc.stdout
    assert f"exportJobs as the operator: {ADMIN_ONLY}" in proc.stdout
    academy.wait_solved(LAB, 30)

    def replay():
        blocked = run_solution(LAB)
        assert blocked.returncode != 0 and "export job refused: fileName may only contain" in blocked.stdout, blocked.stdout
        assert "exs-" not in blocked.stdout

    def still_works():
        job = create(admin_api, "CSV", "audit-secure.csv")["data"]["createExportJob"]
        assert job["status"] == "completed"
        csv = admin_api.get("/api/v2/exports/audit-secure.csv")
        assert csv.status_code == 200 and csv.text.startswith("timestamp,user,action,target,source_ip\n")

    secure_then_restore(academy, LAB, replay, still_works=still_works)
