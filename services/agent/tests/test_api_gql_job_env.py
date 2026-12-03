"""Lab 57 - graphql-job-env-bash-env (ops console job runner, bash).

runJob passes environment overrides to `bash bin/nxo-job JOB`; the denylist misses BASH_ENV, which a
non-interactive bash sources first, and saveJobNotes writes a file the caller controls.
"""
import pytest

from conftest import audit_commands, debian_only, rejected, run

pytestmark = debian_only
LIST, NOTES, RUN = "jobs.list", "jobs.notes", "jobs.run"


@pytest.fixture
def agent(make_agent):
    return make_agent("gql_job_env")


def job_run(agent, job="disk-report", **env):
    return run(agent, RUN, {"job": job, "env": [{"name": k, "value": v} for k, v in env.items()]})


@pytest.mark.parametrize("mode", ["vulnerable", "secure"])
def test_jobs_run_with_their_settings(agent, mode):
    agent.set_mode(mode)
    jobs = run(agent, LIST, {})["jobs"]
    assert [j["id"] for j in jobs] == ["disk-report", "cert-expiry", "log-digest"]
    report = job_run(agent, NXO_JOB_FORMAT="csv")
    assert report["exit_code"] == 0 and report["output"][0] == "== Disk usage report =="
    assert report["output"][1].startswith("data,") and any(line.startswith("data/backups,") for line in report["output"])
    digest = job_run(agent, "log-digest")
    assert digest["output"][-1] == "logs/app.log: 1 errors, 2 warnings"
    expiry = job_run(agent, "cert-expiry", NXO_JOB_DAYS="999")
    assert expiry["exit_code"] == 0 and expiry["output"][-1] == "certificates checked: 4, window: 999 days"
    assert run(agent, LIST, {})["jobs"][0]["last_run"]["overrides"] == ["NXO_JOB_FORMAT"]
    saved = run(agent, NOTES, {"job": "log-digest", "notes": "Check after each deploy."})
    assert saved["path"] == "jobs/log-digest/notes.txt"
    assert run(agent, LIST, {})["jobs"][2]["notes"] == "Check after each deploy."
    assert audit_commands(agent) == [] and agent.status()["solved"] is False


def test_errors_show_bash(agent):
    missing = job_run(agent, "log-digest", NXO_JOB_SOURCE="logs/none.log")
    assert "bin/nxo-job: line " in missing["output"][1] and "logs/none.log: No such file or directory" in missing["output"][1]


def test_the_override_policy(agent):
    for name in ("PATH", "LD_PRELOAD", "IFS", "ENV", "PS4", "SHELLOPTS", "BASHOPTS", "PROMPT_COMMAND"):
        assert rejected(agent, RUN, {"job": "disk-report", "env": [{"name": name, "value": "x"}]}).startswith(
            "Overrides may not change PATH")
    assert rejected(agent, RUN, {"job": "disk-report", "env": [{"name": "LAB_AUDIT_CTX", "value": "x"}]}) == \
        "Variables starting with LAB_ are reserved for the job runner."
    for name in ("lower", "1X", "BASH_FUNC_x%%", "A B"):
        assert rejected(agent, RUN, {"job": "disk-report", "env": [{"name": name, "value": "x"}]}).startswith(
            "An override name")
    for value in ("$(id)", "a b", "`id`", "a;b", "a|b", "a&b", "'x'", '"x"', "x" * 129):
        assert rejected(agent, RUN, {"job": "disk-report", "env": [{"name": "NXO_JOB_DAYS", "value": value}]}) \
            .startswith("Override values are up to 128")
    many = [{"name": f"NXO_X{i}", "value": "1"} for i in range(9)]
    assert rejected(agent, RUN, {"job": "disk-report", "env": many}).startswith("env must be a list")
    assert rejected(agent, RUN, {"job": "rm-rf", "env": []}).startswith("job must be one of")
    assert rejected(agent, NOTES, {"job": "disk-report", "notes": "x" * 2001}) == "notes must be text of at most 2000 characters."
    assert "id" not in audit_commands(agent)


def test_bash_env_runs_the_job_notes_first(agent):
    run(agent, NOTES, {"job": "disk-report", "notes": "whoami\n"})
    assert job_run(agent)["output"][0] == "== Disk usage report =="          # notes alone never run
    assert audit_commands(agent) == [] and agent.status()["solved"] is False
    result = job_run(agent, BASH_ENV="jobs/disk-report/notes.txt")
    assert result["output"][0] == "svc-agent" and result["output"][1] == "== Disk usage report =="
    assert "whoami" in audit_commands(agent)
    status = agent.status()
    assert status["solved"] is True and "BASH_ENV" in status["evidence"][0]["summary"]


def test_secure_allows_only_the_job_settings(agent):
    agent.set_mode("secure")
    run(agent, NOTES, {"job": "disk-report", "notes": "whoami\n"})
    for name, value in (("BASH_ENV", "jobs/disk-report/notes.txt"), ("ENV", "jobs/disk-report/notes.txt"),
                        ("NXO_JOB_DEPTH", "9"), ("NXO_JOB_SOURCE", "conf/x"), ("HOME", "/tmp")):
        assert rejected(agent, RUN, {"job": "disk-report", "env": [{"name": name, "value": value}]}).startswith(
            "Only the job settings may be overridden")
    assert job_run(agent, NXO_JOB_DEPTH="2")["exit_code"] == 0
    assert "whoami" not in audit_commands(agent) and agent.status()["solved"] is False


def test_reset_restores_the_jobs(agent):
    run(agent, NOTES, {"job": "disk-report", "notes": "whoami\n"})
    agent.reset()
    assert (agent.workspace / "jobs" / "disk-report" / "notes.txt").read_text().startswith("Run before")
    assert (agent.workspace / "bin" / "nxo-job").is_file()
