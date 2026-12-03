"""Lab 50 - soap-snmp-reach-prefix-rules (SnmpReach.CheckReach, BusyBox ash)."""
import os

import pytest

from conftest import alpine_only, audit_commands, rejected, run

pytestmark = alpine_only
TARGETS, REACH = "snmp.targets", "snmp.reach"
PAYLOAD = "127.0.0.1;who''ami"


@pytest.fixture
def agent(make_agent):
    return make_agent("soap_snmp_reach")


def reach(agent, host, community="nexaops-ro"):
    return run(agent, REACH, {"host": host, "community": community})


def test_module_contract():
    from nexaops_agent.labs import soap_snmp_reach
    assert soap_snmp_reach.LAB_ID == "soap-snmp-reach-prefix-rules"
    assert set(soap_snmp_reach.OPERATIONS) == {TARGETS, REACH}
    assert os.path.realpath("/bin/sh").endswith("busybox")


@pytest.mark.parametrize("mode", ["vulnerable", "secure"])
def test_targets_and_reach_work(agent, mode):
    agent.set_mode(mode)
    targets = run(agent, TARGETS, {})["targets"]
    assert {t["community"] for t in targets} == {"nexaops-ro", "monitoring", "branch-ro"}
    result = reach(agent, "127.0.0.1")
    assert result["reachable"] is True and result["exitCode"] == 0, result
    assert any("1 packets received" in line for line in result["output"])
    assert rejected(agent, REACH, {"host": "127.0.0.1", "community": "public"}).startswith("community must be")
    assert "whoami" not in audit_commands(agent)


def test_whitespace_and_command_names_are_refused(agent):
    for host, message in (("127.0.0.1; whoami", "whitespace"), ("127.0.0.1\twhoami", "whitespace"),
                          ("127.0.0.1;whoami", "command name 'whoami'"), ("127.0.0.1;ID", "command name 'ID'"),
                          ("x" * 49, "1 to 48")):
        assert message in rejected(agent, REACH, {"host": host, "community": "nexaops-ro"}), host
    assert "whoami" not in audit_commands(agent)
    assert not agent.status()["solved"]


def test_separator_and_split_word_run_whoami(agent):
    result = reach(agent, PAYLOAD)
    assert "svc-agent" in result["output"], result
    assert "whoami" in audit_commands(agent)
    status = agent.status()
    assert status["solved"] and "SOAP rule set" in status["evidence"][0]["summary"]


def test_ifs_arguments_work_too(agent):
    result = reach(agent, "127.0.0.1;i''d${IFS}-un")
    assert "svc-agent" in result["output"]
    assert not agent.status()["solved"]          # only whoami completes the lab


def test_secure_blocks(agent):
    agent.set_mode("secure")
    for payload in (PAYLOAD, "127.0.0.1;who''ami", "$(who''ami)", "-c1", "127.0.0.1|who''ami"):
        assert rejected(agent, REACH, {"host": payload, "community": "nexaops-ro"}) == \
            "host must be a device host name or IP address.", payload
    assert "whoami" not in audit_commands(agent)
    assert not agent.status()["solved"]


def test_whoami_outside_the_check_does_not_count(agent):
    import subprocess
    subprocess.run(["whoami"], check=False, capture_output=True)
    run(agent, TARGETS, {})
    assert not agent.status()["solved"]


def test_reset_restores_targets(agent):
    (agent.workspace / "conf" / "targets.json").write_text("[]")
    agent.reset()
    assert len(run(agent, TARGETS, {})["targets"]) == 4
