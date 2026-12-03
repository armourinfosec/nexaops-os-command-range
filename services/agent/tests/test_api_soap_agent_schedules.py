"""Lab 49 - soap-schedule-comment-dash-echo (AgentSchedules; a comment written with dash's echo)."""
import pytest

from conftest import audit_commands, debian_only, rejected, run

pytestmark = debian_only
PAYLOAD = "requested by ops\\nwhoami"          # the two characters \ and n, as a SOAP client sends them


@pytest.fixture
def agent(make_agent):
    return make_agent("soap_agent_schedules")


def add(agent, comment, name="disk-watch", check="disk-usage"):
    return run(agent, "schedules.add", {"name": name, "check": check, "comment": comment})


def test_module_contract():
    from nexaops_agent.labs import soap_agent_schedules
    assert soap_agent_schedules.LAB_ID == "soap-schedule-comment-dash-echo"
    assert soap_agent_schedules.OPERATIONS["schedules.add"] == ("vulnerable_add", "secure_add")
    assert soap_agent_schedules.OPERATIONS["schedules.run"] == ("run_schedule", "run_schedule")


@pytest.mark.parametrize("mode", ["vulnerable", "secure"])
def test_schedules_work(agent, mode):
    agent.set_mode(mode)
    assert [c["name"] for c in run(agent, "schedules.checks", {})["checks"]] == ["disk-usage", "load-average", "clock"]
    assert [s["name"] for s in run(agent, "schedules.list", {})["schedules"]] == ["loadwatch", "nightly-disk"]
    added = add(agent, "Disk check for the runners (OPS-2301)")
    assert added["status"] == "scheduled" and added["lines"] == 3
    lines = run(agent, "schedules.preview", {"name": "disk-watch"})["lines"]
    assert lines[1] == "# Disk check for the runners (OPS-2301)"
    ran = run(agent, "schedules.run", {"name": "disk-watch"})
    assert ran["exitCode"] == 0 and ran["output"][0].startswith("disk-usage ")
    clock = add(agent, "", name="clock-drift", check="clock")
    assert clock["lines"] == 2 and run(agent, "schedules.run", {"name": "clock-drift"})["output"][0].startswith("clock 20")
    assert audit_commands(agent) == [] and agent.status()["solved"] is False


def test_comment_rules(agent):
    for comment in ("x; whoami", "x | whoami", "x && whoami", "$(whoami)", "`whoami`", "x' ; whoami '", 'x"y',
                    "x > /tmp/y", "line\nbreak"):
        assert rejected(agent, "schedules.add", {"name": "a", "check": "clock", "comment": comment}) == \
            "comment may not contain ; | & $ ` ' \" < > or line breaks."
    assert rejected(agent, "schedules.add", {"name": "a", "check": "clock", "comment": "x" * 121}).startswith(
        "comment is longer")
    assert rejected(agent, "schedules.add", {"name": "A B", "check": "clock", "comment": ""}).startswith("name may")
    assert rejected(agent, "schedules.add", {"name": "a", "check": "ls", "comment": ""}).startswith("check must be")
    assert audit_commands(agent) == []


def test_dash_echo_decodes_backslash_escapes(agent):
    add(agent, "C:\\new\\data a\\tb")
    lines = run(agent, "schedules.preview", {"name": "disk-watch"})["lines"]
    assert lines[1] == "# C:" and lines[2] == "ew\\data a\tb"      # \n -> new line, \t -> tab, \d stays


def test_backslash_n_in_a_comment_runs_a_command(agent):
    add(agent, PAYLOAD)
    lines = run(agent, "schedules.preview", {"name": "disk-watch"})["lines"]
    assert lines[1:3] == ["# requested by ops", "whoami"]
    assert audit_commands(agent) == [] and agent.status()["solved"] is False      # written, not run yet
    ran = run(agent, "schedules.run", {"name": "disk-watch"})
    assert ran["output"][0] == "svc-agent"
    status = agent.status()
    assert status["solved"] is True and "whoami executed" in status["evidence"][0]["summary"]


def test_whoami_outside_a_run_does_not_count(agent):
    from nexaops_agent.core import OpContext

    OpContext(agent, "other", "t", "interactive").shell("whoami")
    assert audit_commands(agent) == ["whoami"] and agent.status()["solved"] is False


def test_secure_build_writes_the_comment_literally(agent):
    agent.set_mode("secure")
    add(agent, PAYLOAD)
    lines = run(agent, "schedules.preview", {"name": "disk-watch"})["lines"]
    assert lines[1] == "# requested by ops\\nwhoami" and len(lines) == 3
    ran = run(agent, "schedules.run", {"name": "disk-watch"})
    assert "svc-agent" not in ran["output"]
    assert audit_commands(agent) == [] and agent.status()["solved"] is False


def test_unknown_schedule_and_reset(agent):
    assert rejected(agent, "schedules.run", {"name": "nope"}).startswith("There is no scheduled check named nope")
    add(agent, PAYLOAD)
    agent.reset()
    assert [s["name"] for s in run(agent, "schedules.list", {})["schedules"]] == ["loadwatch", "nightly-disk"]
    assert agent.status()["solved"] is False
