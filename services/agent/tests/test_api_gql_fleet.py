"""Lab 37 - graphql-fleet-suggestions-procfs (fleet enrolment gateway, dash, Linux procfs)."""
import os
import re
import time

import pytest

from conftest import debian_only, rejected, run
from nexaops_agent.labs import gql_fleet_diagnostics as lab

pytestmark = debian_only


@pytest.fixture
def agent(make_agent):
    agent = make_agent("gql_fleet_diagnostics")
    yield agent
    lab.stop_helper(agent.workspace)


def helper_pid(agent) -> int:
    for _ in range(50):
        pids = lab._helper_pids(agent.workspace)
        if pids:
            return pids[0]
        time.sleep(0.05)
    raise AssertionError("the enrolment helper is not running")


def helper_token(agent) -> str:
    environ = open(f"/proc/{helper_pid(agent)}/environ", "rb").read().decode()
    return dict(item.split("=", 1) for item in environ.split("\0") if "=" in item)["NEXAOPS_ENROL_TOKEN"]


def every_file(root):
    for path, _dirs, files in os.walk(root):
        for name in files:
            yield os.path.join(path, name)


def test_token_lives_only_in_the_helper_environment(agent):
    token = helper_token(agent)
    assert re.fullmatch(r"enr_[0-9a-f]{32}", token)
    assert token not in "".join(f"{k}={v}" for k, v in os.environ.items())
    for name in every_file(agent.workspace):
        assert token.encode() not in open(name, "rb").read(), name
    assert agent.state["secrets"] == {"enrol_token_sha256": lab._digest(token)}


@pytest.mark.parametrize("mode", ["vulnerable", "secure"])
def test_probes_work_in_both_modes(agent, mode):
    agent.set_mode(mode)
    assert re.search(r"^load average: ", "\n".join(run(agent, "fleet.diagnostics", {"probe": "uptime"})["output"]), re.M)
    assert run(agent, "fleet.diagnostics", {"probe": "memory"})["output"][0].startswith("MemTotal:")
    assert run(agent, "fleet.diagnostics", {"probe": "disk"})["output"][0].startswith("workspace: ")
    enrolment = run(agent, "fleet.diagnostics", {"probe": "enrolment"})["output"]
    assert f"enrolment helper: running (pid {helper_pid(agent)})" in enrolment
    assert agent.status()["solved"] is False


def test_unknown_probe_lists_the_probes(agent):
    out = run(agent, "fleet.diagnostics", {"probe": "cpu"})["output"]
    assert any("probes/cpu.sh" in line for line in out) and out[-1] == "available probes: uptime, disk, memory, enrolment"


def test_procfs_discloses_the_token_and_solves(agent):
    token, pid = helper_token(agent), helper_pid(agent)
    result = run(agent, "fleet.diagnostics", {"probe": f"x; xargs -0 -n1 < /proc/{pid}/environ #"})
    assert f"NEXAOPS_ENROL_TOKEN={token}" in result["output"]
    status = agent.status()
    assert status["solved"] is True and "enrolment token" in status["evidence"][0]["summary"]


def test_wildcard_payload_without_knowing_the_pid(agent):
    token = helper_token(agent)
    result = run(agent, "fleet.diagnostics",
                 {"probe": "x; cat /proc/[0-9]*/environ 2>/dev/null | tr '\\0' '\\n' | grep ENROL_TOKEN #"})
    assert f"NEXAOPS_ENROL_TOKEN={token}" in result["output"] and agent.status()["solved"] is True


def test_a_wrong_token_does_not_solve(agent):
    run(agent, "fleet.diagnostics", {"probe": "x; echo enr_" + "0" * 32 + " #"})
    assert agent.status()["solved"] is False


def test_reset_rotates_the_token_and_restarts_the_helper(agent):
    token, pid = helper_token(agent), helper_pid(agent)
    agent.reset()
    assert helper_pid(agent) != pid and helper_token(agent) != token
    assert len(lab._helper_pids(agent.workspace)) == 1


def test_a_stopped_helper_is_started_again(agent):
    old = helper_token(agent)
    lab.stop_helper(agent.workspace)
    assert lab._helper_pids(agent.workspace) == []
    run(agent, "fleet.diagnostics", {"probe": "uptime"})
    token = helper_token(agent)
    assert token != old and agent.state["secrets"]["enrol_token_sha256"] == lab._digest(token)
    run(agent, "fleet.diagnostics", {"probe": f"x; xargs -0 -n1 < /proc/{helper_pid(agent)}/environ #"})
    assert agent.status()["solved"] is True


def test_secure_build_blocks_the_probe(agent):
    agent.set_mode("secure")
    pid = helper_pid(agent)
    for probe in (f"x; xargs -0 -n1 < /proc/{pid}/environ #", "uptime;id", "../../proc/self/environ"):
        assert rejected(agent, "fleet.diagnostics", {"probe": probe}) == lab.PROBE_MESSAGE
    assert agent.status()["solved"] is False


def test_module_contract():
    assert lab.LAB_ID == "graphql-fleet-suggestions-procfs"
    assert lab.OPERATIONS == {"fleet.diagnostics": ("vulnerable_diagnostics", "secure_diagnostics")}
