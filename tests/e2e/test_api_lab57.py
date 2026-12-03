"""Lab 57 - graphql-job-env-bash-env, end to end through the NexaOps port (the gateway) with the operator's key.

Checks the override policy (name format, denylist, value character set), the bash fingerprint and that job notes
alone never run, runs the lab's solution script (notes `whoami`, then runJob with BASH_ENV), waits for the solve,
then runs the script again against the secure build (it must be refused) and leaves the lab reset in vulnerable
mode with the documented settings still working.
"""
from __future__ import annotations

import re

from conftest import run_solution, secure_then_restore

LAB = "graphql-job-env-bash-env"
RUN = "mutation ($input: JobRunInput!) { runJob(input: $input) { job exitCode overrides output } }"


def run_job(api, job, **env):
    overrides = [{"name": name, "value": value} for name, value in env.items()]
    return api.graphql(RUN, {"input": {"job": job, "env": overrides}}).json()


def test_lab57_graphql_job_env_bash_env(api, academy):
    academy.fresh(LAB)
    state = academy.status(LAB)
    assert state["deployed"] is True and state["agent_online"] is True

    jobs = api.graphql("{ jobs { id settings } }").json()["data"]["jobs"]
    assert [j["id"] for j in jobs] == ["disk-report", "cert-expiry", "log-digest"]
    normal = run_job(api, "disk-report", NXO_JOB_FORMAT="csv")["data"]["runJob"]
    assert normal["exitCode"] == 0 and normal["output"][0] == "== Disk usage report =="
    assert normal["overrides"] == ["NXO_JOB_FORMAT"]

    # The override policy, rule by rule.
    for name in ("PATH", "LD_PRELOAD", "ENV", "SHELLOPTS", "PS4"):
        refused = run_job(api, "disk-report", **{name: "x"})
        assert refused["errors"][0]["message"].startswith("Overrides may not change PATH, LD_*, IFS, ENV"), refused
    for value in ("$(id)", "a b", "`id`", "a;id"):
        refused = run_job(api, "disk-report", NXO_JOB_DAYS=value)
        assert refused["errors"][0]["message"].startswith("Override values are up to 128"), refused
    assert run_job(api, "disk-report", lower="x")["errors"][0]["message"].startswith("An override name")

    # The quirk: a failing job reports in bash's format.
    failed = run_job(api, "log-digest", NXO_JOB_SOURCE="logs/none.log")["data"]["runJob"]
    assert any(re.fullmatch(r"bin/nxo-job: line \d+: logs/none\.log: No such file or directory", line)
               for line in failed["output"]), failed["output"]

    # Notes are only notes until something reads them.
    saved = api.graphql('mutation { saveJobNotes(job: "disk-report", notes: "whoami\\n") { path } }').json()
    assert saved["data"]["saveJobNotes"]["path"] == "jobs/disk-report/notes.txt"
    assert run_job(api, "disk-report")["data"]["runJob"]["output"][0] == "== Disk usage report =="
    assert not academy.status(LAB)["agent_solved"]

    proc = run_solution(LAB)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert proc.stdout.strip().endswith("whoami: svc-agent"), proc.stdout
    academy.wait_solved(LAB, 30)

    def replay():
        again = run_solution(LAB)
        assert again.returncode != 0, again.stdout
        assert "refused: Only the job settings may be overridden" in again.stderr, again.stderr

    def still_works():
        result = run_job(api, "disk-report", NXO_JOB_DEPTH="2")["data"]["runJob"]
        assert result["exitCode"] == 0 and result["output"][0] == "== Disk usage report =="
        notes = api.graphql('mutation { saveJobNotes(job: "log-digest", notes: "after each deploy") { path } }').json()
        assert notes["data"]["saveJobNotes"]["path"] == "jobs/log-digest/notes.txt"

    secure_then_restore(academy, LAB, replay, still_works=still_works)
