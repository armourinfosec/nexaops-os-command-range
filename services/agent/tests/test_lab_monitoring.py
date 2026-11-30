"""Lab 3 - blind-host-monitoring-timing."""
import pytest

from conftest import audit_commands, closed_port, debian_only, rejected, run

pytestmark = debian_only
OP = "availability.check"


@pytest.fixture
def agent(make_agent):
    return make_agent("host_monitoring")


@pytest.mark.parametrize("mode", ["vulnerable", "secure"])
def test_reachable_and_unreachable(agent, listener, mode):
    agent.set_mode(mode)
    assert run(agent, OP, {"address": "127.0.0.1", "port": listener})["reachable"] is True
    assert run(agent, OP, {"address": "127.0.0.1", "port": closed_port()})["reachable"] is False
    assert set(run(agent, OP, {"address": "127.0.0.1", "port": listener})) == {"reachable", "latency_ms", "checked_at"}


def test_time_based_detection_completes_the_lab(agent):
    result = run(agent, OP, {"address": "127.0.0.1 1; sleep 4 #", "port": 22})
    assert result["latency_ms"] >= 4000
    assert agent.status()["solved"] is True


def test_short_delay_does_not_count(agent):
    run(agent, OP, {"address": "127.0.0.1 1; sleep 1 #", "port": 22})
    assert agent.status()["solved"] is False


def test_boolean_channel(agent):
    assert run(agent, OP, {"address": "x || true #", "port": 22})["reachable"] is True
    assert run(agent, OP, {"address": "x || false #", "port": 22})["reachable"] is False


def test_secure_blocks_the_payload(agent):
    agent.set_mode("secure")
    assert rejected(agent, OP, {"address": "127.0.0.1 1; sleep 4 #", "port": 22}) == "Enter a valid host name or IP address."
    assert "sleep" not in audit_commands(agent)
    assert agent.status()["solved"] is False
