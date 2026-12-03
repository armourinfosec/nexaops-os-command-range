"""Lab 17 - rest-traceroute-content-type (Automation API traceroute, dash)."""
import pytest

from conftest import audit_commands, debian_only, rejected, run

pytestmark = debian_only
OP = "api.traceroute"


@pytest.fixture
def agent(make_agent):
    return make_agent("api_traceroute")


@pytest.mark.parametrize("mode", ["vulnerable", "secure"])
def test_traceroute_works(agent, mode):
    agent.set_mode(mode)
    result = run(agent, OP, {"target": "127.0.0.1", "max_hops": "2"})
    assert result["exit_code"] == 0 and any("traceroute to 127.0.0.1" in line for line in result["output"])
    assert result["max_hops"] == 2
    assert agent.status()["solved"] is False


@pytest.mark.parametrize("payload", ["127.0.0.1;whoami", "127.0.0.1|whoami", "127.0.0.1 && whoami",
                                     "127.0.0.1\nwhoami", "$(whoami)"])
def test_unchecked_target_completes_the_lab(agent, payload):
    result = run(agent, OP, {"target": payload, "max_hops": 1})
    assert any("svc-agent" in line for line in result["output"])
    status = agent.status()
    assert status["solved"] is True and "Automation API traceroute" in status["evidence"][0]["summary"]


def test_secure_blocks_the_payload(agent):
    agent.set_mode("secure")
    for payload in ("127.0.0.1;whoami", "$(whoami)", "-I 127.0.0.1"):
        assert rejected(agent, OP, {"target": payload, "max_hops": 1}) == "target must be a host name or IP address."
    assert "whoami" not in audit_commands(agent)
    assert agent.status()["solved"] is False


def test_validation(agent):
    assert rejected(agent, OP, {"target": ""}) == "target must be a host name or IP address."
    assert rejected(agent, OP, {"target": "127.0.0.1", "max_hops": 40}) == "max_hops must be between 1 and 15."
    assert rejected(agent, OP, {"target": {"a": 1}}) == "The request contains an invalid value."
