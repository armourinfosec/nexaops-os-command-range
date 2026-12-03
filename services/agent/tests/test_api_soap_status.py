"""Lab 26 - soap-wssecurity-created-timing (monitoring-agent status, WS-Security wsu:Created, dash)."""
from datetime import datetime, timedelta, timezone

import pytest

from conftest import audit_commands, debian_only, rejected, run

pytestmark = debian_only
MESSAGE = "wsu:Created must be a UTC timestamp such as 2026-12-03T08:00:00Z."


def stamp(delta_seconds: int = 0) -> str:
    return (datetime.now(timezone.utc) + timedelta(seconds=delta_seconds)).strftime("%Y-%m-%dT%H:%M:%SZ")


@pytest.fixture
def agent(make_agent):
    return make_agent("soap_agent_status")


@pytest.mark.parametrize("mode", ["vulnerable", "secure"])
def test_fresh_token_reads_the_status(agent, mode):
    agent.set_mode(mode)
    listed = run(agent, "status.list", {"created": stamp(-5)})
    assert listed["token"] == "fresh" and listed["count"] == 5
    assert [a["name"] for a in listed["agents"]][:2] == ["fra1-mon-01", "fra1-mon-02"]
    one = run(agent, "status.get", {"agentName": "ams1-mon-01", "created": stamp()})
    assert one["token"] == "fresh" and one["agent"]["state"] == "degraded" and one["agent"]["last_heartbeat"]
    assert rejected(agent, "status.get", {"agentName": "nope", "created": stamp()}) == "Unknown monitoring agent."
    assert agent.status()["solved"] is False


@pytest.mark.parametrize("mode", ["vulnerable", "secure"])
def test_stale_or_future_token_is_expired(agent, mode):
    agent.set_mode(mode)
    assert run(agent, "status.list", {"created": stamp(-600)}) == {"token": "expired"}
    assert run(agent, "status.get", {"agentName": "fra1-mon-01", "created": stamp(600)}) == {"token": "expired"}
    assert run(agent, "status.list", {"created": "2026-01-01T00:00:00.250Z"}) == {"token": "expired"}


def test_nothing_from_the_shell_comes_back(agent):
    assert rejected(agent, "status.list", {"created": "$(whoami)" + stamp()}) == MESSAGE
    result = run(agent, "status.list", {"created": stamp() + '" +%s; whoami >/dev/null; echo "'})
    assert "svc-agent" not in str(result) and result["token"] == "fresh"
    assert audit_commands(agent) == ["whoami", "whoami"]       # it ran, blind


@pytest.mark.parametrize("payload", ["$(sleep 5){now}", "{now}`sleep 5`", '{now}" +%s; sleep 5 #'])
def test_time_based_detection_completes_the_lab(agent, payload):
    result = run(agent, "status.get", {"agentName": "fra1-mon-01", "created": payload.format(now=stamp())})
    assert result["token"] == "fresh" and result["agent"]["name"] == "fra1-mon-01"
    status = agent.status()
    assert status["solved"] is True and "WS-Security timestamp" in status["evidence"][0]["summary"]


@pytest.mark.parametrize("payload", ['{now}"; sleep 5; echo "', "$(sleep 5)not a date"])
def test_delay_counts_even_when_the_token_is_refused(agent, payload):
    assert rejected(agent, "status.list", {"created": payload.format(now=stamp())}) == MESSAGE
    assert agent.status()["solved"] is True


def test_short_delay_does_not_count(agent):
    run(agent, "status.list", {"created": "$(sleep 1)" + stamp()})
    assert "sleep" in audit_commands(agent)
    assert agent.status()["solved"] is False


def test_secure_blocks_the_payload(agent):
    agent.set_mode("secure")
    for payload in ("$(sleep 5)" + stamp(), stamp() + '"; sleep 5; echo "', "next friday", stamp() + "+01:00"):
        assert rejected(agent, "status.list", {"created": payload}) == MESSAGE
    assert "sleep" not in audit_commands(agent)
    assert agent.status()["solved"] is False


def test_validation(agent):
    assert rejected(agent, "status.list", {}) == MESSAGE
    assert rejected(agent, "status.list", {"created": "x" * 201}) == MESSAGE
    assert rejected(agent, "status.list", {"created": "yesterday at noon-ish"}) == MESSAGE
