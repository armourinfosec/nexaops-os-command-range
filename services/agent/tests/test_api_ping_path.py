"""Lab 14 - rest-ping-path-target (Automation API ping, dash)."""
import pytest

from conftest import audit_commands, debian_only, rejected, run

pytestmark = debian_only
OP = "api.ping"


@pytest.fixture
def agent(make_agent):
    return make_agent("api_ping_path")


@pytest.mark.parametrize("mode", ["vulnerable", "secure"])
def test_ping_works(agent, mode):
    agent.set_mode(mode)
    result = run(agent, OP, {"target": "127.0.0.1", "count": 1})
    assert result["reachable"] is True and any("1 packets transmitted" in line for line in result["output"])
    assert agent.status()["solved"] is False


@pytest.mark.parametrize("payload", ["127.0.0.1;whoami", "127.0.0.1 && whoami", "127.0.0.1|whoami",
                                     "127.0.0.1\nwhoami"])
def test_decoded_path_payload_completes_the_lab(agent, payload):
    result = run(agent, OP, {"target": payload, "count": 1})
    assert "svc-agent" in result["output"]
    status = agent.status()
    assert status["solved"] is True and "Automation API ping" in status["evidence"][0]["summary"]


def test_secure_blocks_the_payload(agent):
    agent.set_mode("secure")
    assert rejected(agent, OP, {"target": "127.0.0.1;whoami", "count": 1}) == "target must be a host name or IP address."
    assert rejected(agent, OP, {"target": "-c 1000 127.0.0.1"})
    assert "whoami" not in audit_commands(agent)
    assert agent.status()["solved"] is False


def test_validation(agent):
    assert rejected(agent, OP, {"target": ""}) == "target must be a host name or IP address."
    assert rejected(agent, OP, {"target": "127.0.0.1", "count": 9}) == "count must be between 1 and 5."
