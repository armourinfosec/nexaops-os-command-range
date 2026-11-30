"""Lab 2 - basic-dns-substitution (resolver, dash)."""
import pytest

from conftest import FLEET_HOST, audit_commands, debian_only, needs_fleet, rejected, run

pytestmark = debian_only
OP = "dns.lookup"


@pytest.fixture
def agent(make_agent):
    return make_agent("dns_lookup")


@needs_fleet
@pytest.mark.parametrize("mode", ["vulnerable", "secure"])
def test_lookup_resolves_fleet_host(agent, mode):
    agent.set_mode(mode)
    result = run(agent, OP, {"hostname": FLEET_HOST, "record_type": "A"})
    assert result["exit_code"] == 0 and "Address" in result["output"] and FLEET_HOST in result["output"]


def test_substitution_discloses_the_key(agent):
    key = agent.state["secrets"]["resolver_key"]
    keyfile = agent.workspace / "conf" / "resolver.key"
    result = run(agent, OP, {"hostname": f"$(cat {keyfile})", "record_type": "A"})
    assert key in result["output"]
    assert agent.status()["solved"] is True


def test_backticks_also_work(agent):
    key = agent.state["secrets"]["resolver_key"]
    result = run(agent, OP, {"hostname": f"`cat {agent.workspace}/conf/resolver.key`", "record_type": "A"})
    assert key in result["output"]


def test_denylist_rejects_separators(agent):
    for payload in ("x; id", "x && id", "x | id", "x\nid"):
        assert rejected(agent, OP, {"hostname": payload, "record_type": "A"}) == "Hostname contains invalid characters."


def test_secure_blocks_substitution(agent):
    agent.set_mode("secure")
    msg = rejected(agent, OP, {"hostname": f"$(cat {agent.workspace}/conf/resolver.key)", "record_type": "A"})
    assert msg == "Enter a valid host name."
    assert agent.status()["solved"] is False
    assert audit_commands(agent) == []


def test_reset_rotates_key(agent):
    old = agent.state["secrets"]["resolver_key"]
    agent.reset()
    assert agent.state["secrets"]["resolver_key"] != old
