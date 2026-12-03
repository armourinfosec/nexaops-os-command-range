"""Lab 21 - rest-check-method-override (synthetic check runner, dash)."""
import pytest

from conftest import audit_commands, closed_port, debian_only, rejected, run

pytestmark = debian_only
PAYLOAD = "127.0.0.1 22;whoami #"


@pytest.fixture
def agent(make_agent):
    return make_agent("api_synthetic_checks")


def test_seeded_checks(agent):
    items = run(agent, "checks.list", {})["items"]
    assert [c["id"] for c in items] == [101, 102, 103, 104]
    assert items[0]["host"] == "web-01.nexaops.internal" and items[0]["port"] == 443


@pytest.mark.parametrize("mode", ["vulnerable", "secure"])
def test_update_then_run(agent, listener, mode):
    agent.set_mode(mode)
    stored = run(agent, "checks.update", {"id": 101, "host": "127.0.0.1", "port": listener})
    assert stored["host"] == "127.0.0.1" and stored["port"] == listener and stored["updated_by"] == "marcus.chen"
    result = run(agent, "checks.run", {"id": 101})
    assert result["status"] == "up" and result["exit_code"] == 0
    run(agent, "checks.update", {"id": 101, "port": closed_port()})
    assert run(agent, "checks.run", {"id": 101})["status"] == "down"
    assert run(agent, "checks.list", {})["items"][0]["last_status"] == "down"
    assert agent.status()["solved"] is False


def test_stored_host_executes_only_when_the_check_runs(agent):
    stored = run(agent, "checks.update", {"id": 102, "host": PAYLOAD})
    assert stored["host"] == PAYLOAD
    assert audit_commands(agent) == [] and agent.status()["solved"] is False
    result = run(agent, "checks.run", {"id": 102})
    assert "svc-agent" in result["output"]
    status = agent.status()
    assert status["solved"] is True and "stored synthetic check" in status["evidence"][0]["summary"]


@pytest.mark.parametrize("payload", ["127.0.0.1;whoami;#", "$(whoami).nexaops.internal", "127.0.0.1|whoami #"])
def test_other_separators(agent, payload):
    run(agent, "checks.update", {"id": 103, "host": payload})
    run(agent, "checks.run", {"id": 103})
    assert "whoami" in audit_commands(agent) and agent.status()["solved"] is True


def test_secure_blocks_the_payload(agent):
    agent.set_mode("secure")
    assert rejected(agent, "checks.update", {"id": 101, "host": PAYLOAD}) == "host must be a host name or IP address."
    assert run(agent, "checks.list", {})["items"][0]["host"] == "web-01.nexaops.internal"
    assert "whoami" not in audit_commands(agent)
    assert agent.status()["solved"] is False


def test_secure_revalidates_a_host_stored_earlier(agent):
    run(agent, "checks.update", {"id": 104, "host": PAYLOAD})  # stored while vulnerable
    agent.set_mode("secure")
    assert rejected(agent, "checks.run", {"id": 104}) == "host must be a host name or IP address."
    assert "whoami" not in audit_commands(agent)
    assert agent.status()["solved"] is False


def test_validation(agent):
    assert rejected(agent, "checks.update", {"id": 999, "host": "x"}) == "Unknown check."
    assert rejected(agent, "checks.run", {"id": "abc"}) == "Unknown check."
    assert rejected(agent, "checks.update", {"id": 101, "port": 70000}) == "port must be between 1 and 65535."
    assert rejected(agent, "checks.update", {"id": 101, "host": ""}) == "host must be a host name or IP address."
    assert rejected(agent, "checks.update", {"id": 101, "enabled": "yes"}) == "enabled must be true or false."
