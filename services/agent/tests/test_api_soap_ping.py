"""Lab 23 - soap-agent-ping-wsdl (AgentDiagnostics.PingHost, dash)."""
import pytest

from conftest import audit_commands, debian_only, rejected, run

pytestmark = debian_only
OP = "soap.ping"


@pytest.fixture
def agent(make_agent):
    return make_agent("soap_agent_ping")


def test_module_contract():
    from nexaops_agent.labs import soap_agent_ping
    assert soap_agent_ping.LAB_ID == "soap-agent-ping-wsdl"
    assert soap_agent_ping.OPERATIONS == {"soap.ping": ("vulnerable_ping", "secure_ping")}


@pytest.mark.parametrize("mode", ["vulnerable", "secure"])
def test_ping_works(agent, mode):
    agent.set_mode(mode)
    result = run(agent, OP, {"hostName": "127.0.0.1", "count": "1"})
    assert result["reachable"] is True and any("1 packets transmitted" in line for line in result["output"])
    assert result["probe"] == "test-agent"
    assert agent.status()["solved"] is False


@pytest.mark.parametrize("payload", ["127.0.0.1;whoami", "127.0.0.1 && whoami", "127.0.0.1|whoami",
                                     "127.0.0.1\nwhoami"])
def test_host_name_payload_completes_the_lab(agent, payload):
    result = run(agent, OP, {"hostName": payload, "count": "1"})
    assert "svc-agent" in result["output"]
    status = agent.status()
    assert status["solved"] is True and "PingHost" in status["evidence"][0]["summary"]


def test_secure_blocks_the_payload(agent):
    agent.set_mode("secure")
    assert rejected(agent, OP, {"hostName": "127.0.0.1;whoami", "count": "1"}) == \
        "hostName must be a host name or IP address."
    assert rejected(agent, OP, {"hostName": "-c 1000 127.0.0.1"})
    assert "whoami" not in audit_commands(agent)
    assert agent.status()["solved"] is False


def test_validation(agent):
    assert rejected(agent, OP, {"hostName": ""}) == "hostName must be a host name or IP address."
    assert rejected(agent, OP, {"hostName": "127.0.0.1", "count": "9"}) == "count must be between 1 and 5."
    assert rejected(agent, OP, {"hostName": "127.0.0.1", "count": "two"}) == "count must be between 1 and 5."


def test_whoami_outside_a_ping_does_not_count(agent):
    agent.set_mode("secure")
    run(agent, OP, {"hostName": "127.0.0.1", "count": "1"})
    agent.set_mode("vulnerable")
    run(agent, OP, {"hostName": "127.0.0.1", "count": "1"})
    assert agent.status()["solved"] is False
