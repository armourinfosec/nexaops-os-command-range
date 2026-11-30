"""Lab 9 - blind-scheduled-port-audit."""
import pytest

from conftest import audit_commands, closed_port, debian_only, run

pytestmark = debian_only
OP = "audit.run"


@pytest.fixture
def agent(make_agent):
    return make_agent("port_audit")


def job(targets, ports):
    return {"job_id": 3, "run_id": 41, "targets": targets, "ports": ports}


@pytest.mark.parametrize("mode", ["vulnerable", "secure"])
def test_audit_summary(agent, listener, mode):
    agent.set_mode(mode)
    result = run(agent, OP, job(["127.0.0.1"], [listener, closed_port()]), trigger="scheduler")
    assert result["status"] == "succeeded" and result["probes"] == 2 and result["reachable"] == 1
    assert result["summary"] == "1 of 2 endpoints reachable"


def test_injection_in_scheduled_run_completes_lab(agent):
    result = run(agent, OP, job(["127.0.0.1;id;#"], [22]), trigger="scheduler")
    assert result["status"] == "succeeded"
    assert agent.status()["solved"] is True


def test_failed_run_does_not_count(agent):
    result = run(agent, OP, job(["127.0.0.1;id;exit 3;#"], [22]), trigger="scheduler")
    assert result["status"] == "failed" and "id" in audit_commands(agent)
    assert agent.status()["solved"] is False


def test_interactive_run_does_not_count(agent):
    run(agent, OP, job(["127.0.0.1;id;#"], [22]), trigger="interactive")
    assert agent.status()["solved"] is False


def test_secure_revalidates_at_run_time(agent):
    agent.set_mode("secure")
    result = run(agent, OP, job(["127.0.0.1;id;#"], [22]), trigger="scheduler")
    assert result["status"] == "failed" and result["probes"] == 0
    assert audit_commands(agent) == []
    assert agent.status()["solved"] is False
