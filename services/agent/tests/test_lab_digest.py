"""Lab 8 - second-order-log-digest."""
import pytest

from conftest import audit_commands, debian_only, run

pytestmark = debian_only
OP = "digest.run"
PAYLOAD = "x' /dev/null >/dev/null; whoami >/dev/null; grep -E -c 'ERROR"


@pytest.fixture
def agent(make_agent):
    return make_agent("log_digest")


def rules(pattern, source="application"):
    return {"digest_id": 7, "rules": [{"id": 1, "name": "Errors", "source": "application", "pattern": "ERROR"},
                                      {"id": 2, "name": "Rule", "source": source, "pattern": pattern}]}


@pytest.mark.parametrize("mode", ["vulnerable", "secure"])
def test_counts(agent, mode):
    agent.set_mode(mode)
    result = run(agent, OP, rules("Failed password", "auth"), trigger="scheduler")
    first, second = result["results"]
    assert first["status"] == "ok" and first["matches"] > 0
    assert second["status"] == "ok" and second["matches"] > 0


def test_stored_pattern_executes_only_when_scheduled(agent):
    run(agent, OP, rules(PAYLOAD), trigger="interactive")
    assert "whoami" in audit_commands(agent)
    assert agent.status()["solved"] is False  # must be the scheduler's subsequent run
    result = run(agent, OP, rules(PAYLOAD), trigger="scheduler")
    assert result["results"][1]["status"] == "ok"  # payload keeps the rule looking healthy
    assert agent.status()["solved"] is True


def test_secure_treats_pattern_as_regex(agent):
    agent.set_mode("secure")
    result = run(agent, OP, rules(PAYLOAD), trigger="scheduler")
    assert result["results"][1] == {"rule_id": 2, "matches": 0, "status": "ok"}
    assert audit_commands(agent) == []
    assert agent.status()["solved"] is False


def test_unknown_source(agent):
    assert run(agent, OP, rules("x", "secrets"), trigger="scheduler")["results"][1]["status"] == "error"
