"""Lab 39 - rest-tls-probe-unicode-rules (Automation API TLS probe, dash).

The worker receives the host after NexaOps' edge rules and NFKC normalisation, so these tests send what the
normalised value looks like (ASCII separators); tests/e2e/test_api_lab39.py sends the full-width payload through
the real rule set.
"""
import pytest

from conftest import audit_commands, closed_port, debian_only, rejected, run

pytestmark = debian_only
OP = "tls.probe"


@pytest.fixture
def agent(make_agent):
    return make_agent("api_tls_probe")


@pytest.mark.parametrize("mode", ["vulnerable", "secure"])
def test_probe_reports_reachable_and_closed_endpoints(agent, mode, listener):
    agent.set_mode(mode)
    up = run(agent, OP, {"host": "127.0.0.1", "port": listener})
    assert up["reachable"] is True and up["probe"] == "test-agent" and up["host"] == "127.0.0.1"
    assert any("succeeded" in line for line in up["output"]), up["output"]
    down = run(agent, OP, {"host": "127.0.0.1", "port": closed_port()})
    assert down["reachable"] is False and down["exit_code"] != 0
    assert agent.status()["solved"] is False


@pytest.mark.parametrize("payload", ["gateway;whoami;", "127.0.0.1;whoami;", "$(whoami)", "gateway;who$@ami;"])
def test_normalised_separator_runs_whoami(agent, payload):
    result = run(agent, OP, {"host": payload, "port": 443})
    assert any("svc-agent" in line for line in result["output"]), result["output"]
    status = agent.status()
    assert status["solved"] is True and "TLS endpoint probe" in status["evidence"][0]["summary"]


def test_a_trailing_port_still_runs_whoami(agent):
    # Without a second separator the port becomes whoami's operand: whoami fails, but it ran inside the probe.
    result = run(agent, OP, {"host": "127.0.0.1;whoami", "port": 443})
    assert any("extra operand" in line for line in result["output"])
    assert "whoami" in audit_commands(agent) and agent.status()["solved"] is True


def test_whoami_outside_the_probe_does_not_count(agent):
    agent.set_mode("secure")
    run(agent, OP, {"host": "127.0.0.1", "port": closed_port()})
    agent.set_mode("vulnerable")
    run(agent, OP, {"host": "127.0.0.1", "port": closed_port()})
    assert "whoami" not in audit_commands(agent) and agent.status()["solved"] is False


def test_secure_refuses_anything_but_a_host_name(agent):
    agent.set_mode("secure")
    for payload in ("gateway;whoami;", "$(whoami)", "-e whoami", "gate way"):
        assert rejected(agent, OP, {"host": payload, "port": 443}) == "host must be a host name or IP address."
    assert "whoami" not in audit_commands(agent)
    assert agent.status()["solved"] is False


def test_validation(agent):
    assert rejected(agent, OP, {"host": ""}) == "host must be a host name or IP address."
    assert rejected(agent, OP, {"host": "a" * 300}) == "host must be a host name or IP address."
    assert rejected(agent, OP, {"host": "gateway", "port": 70000}) == "port must be between 1 and 65535."
    assert rejected(agent, OP, {"host": {"a": 1}}) == "The request contains an invalid value."
