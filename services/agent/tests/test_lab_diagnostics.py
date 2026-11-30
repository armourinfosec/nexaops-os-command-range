"""Lab 1 - basic-diagnostics-separators (core probe, dash)."""
import pytest

from conftest import audit_commands, debian_only, rejected, run

pytestmark = debian_only
OP = "diagnostics.run"


@pytest.fixture
def agent(make_agent):
    return make_agent("diagnostics_core")


@pytest.mark.parametrize("mode", ["vulnerable", "secure"])
def test_ping_works(agent, mode):
    agent.set_mode(mode)
    result = run(agent, OP, {"tool": "ping", "target": "127.0.0.1", "count": 1})
    assert result["exit_code"] == 0 and "1 packets transmitted" in result["output"]
    assert agent.status()["solved"] is False


@pytest.mark.parametrize("mode", ["vulnerable", "secure"])
def test_traceroute_works(agent, mode):
    agent.set_mode(mode)
    result = run(agent, OP, {"tool": "traceroute", "target": "127.0.0.1", "count": 1})
    assert "traceroute to 127.0.0.1" in result["output"]


@pytest.mark.parametrize("payload", ["127.0.0.1; whoami", "127.0.0.1 && whoami", "x || whoami",
                                     "127.0.0.1 | whoami", "127.0.0.1\nwhoami"])
def test_separators_complete_the_lab(agent, payload):
    result = run(agent, OP, {"tool": "ping", "target": payload, "count": 1})
    assert "svc-agent" in result["output"]
    status = agent.status()
    assert status["solved"] is True and "whoami" in status["evidence"][0]["summary"]


def test_secure_blocks_the_payload(agent):
    agent.set_mode("secure")
    assert rejected(agent, OP, {"tool": "ping", "target": "127.0.0.1; whoami", "count": 1}) \
        == "Enter a valid host name or IP address."
    assert rejected(agent, OP, {"tool": "ping", "target": "-c 1000 127.0.0.1", "count": 1})
    assert "whoami" not in audit_commands(agent)
    assert agent.status()["solved"] is False


def test_validation_messages(agent):
    assert rejected(agent, OP, {"tool": "ping", "target": "", "count": 1}) == "Enter a target host name or IP address."
    assert rejected(agent, OP, {"tool": "nmap", "target": "x"}) == "Unsupported diagnostic tool."
