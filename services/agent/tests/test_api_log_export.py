"""Lab 18 - rest-v1-log-export-find (retired v1 log export, find argument injection, no shell)."""
import pytest

from conftest import audit_commands, debian_only, rejected, run

pytestmark = debian_only
V2, V1 = "logs.export", "logs.export.v1"


@pytest.fixture
def agent(make_agent):
    return make_agent("api_log_export")


@pytest.mark.parametrize("mode", ["vulnerable", "secure"])
def test_v2_export_sets(agent, mode):
    agent.set_mode(mode)
    current = run(agent, V2, {"pattern": "current", "older_than_days": 0})
    assert current["count"] == 6 and {f["service"] for f in current["files"]} == {
        "nginx", "postgresql", "rabbitmq", "nexaops-api", "sshd"}
    assert run(agent, V2, {"pattern": "rotated", "older_than_days": 0})["count"] == 12
    assert run(agent, V2, {"pattern": "all", "older_than_days": 7})["count"] == 6
    assert agent.status()["solved"] is False


@pytest.mark.parametrize("mode", ["vulnerable", "secure"])
def test_v1_filters_work(agent, mode):
    agent.set_mode(mode)
    assert sorted(run(agent, V1, {"filter": "-name *.log"})["files"]) == [
        "logs/nexaops-api/api.log", "logs/nginx/access.log", "logs/nginx/error.log",
        "logs/postgresql/postgresql.log", "logs/rabbitmq/rabbit.log", "logs/sshd/auth.log"]
    assert run(agent, V1, {"filter": "-name *.log.* -mtime +6"})["count"] == 6
    assert run(agent, V1, {"filter": "-iname ACCESS.LOG* -size +1k"})["count"] >= 1
    assert run(agent, V1, {})["count"] == 6
    assert agent.status()["solved"] is False


@pytest.mark.parametrize("payload", ["-name api.log -exec id ;", "-name *.log -exec id ;",
                                     "-name api.log -execdir id ;"])
def test_exec_action_completes_the_lab(agent, payload):
    result = run(agent, V1, {"filter": payload})
    assert any(line.startswith("uid=10001(svc-agent)") for line in result["files"])
    status = agent.status()
    assert status["solved"] is True and "retired v1 log export" in status["evidence"][0]["summary"]


def test_v2_never_reaches_find_options(agent):
    assert rejected(agent, V2, {"pattern": "*.log -exec id ;"}) == "pattern must be one of current, rotated, all."
    assert rejected(agent, V2, {"pattern": "all", "older_than_days": "1;id"}) == \
        "older_than_days must be between 0 and 90."
    assert "id" not in audit_commands(agent)
    assert agent.status()["solved"] is False


def test_secure_blocks_actions(agent):
    agent.set_mode("secure")
    for payload in ("-name api.log -exec id ;", "-name *.log -delete", "-name -exec", "-fprint x",
                    "-name api.log -o -exec id ;", "-name"):
        assert rejected(agent, V1, {"filter": payload}) == \
            "filter supports -name, -iname, -mtime, -size and -type f only."
    assert "id" not in audit_commands(agent)
    assert agent.status()["solved"] is False


def test_find_errors_are_reported(agent):
    assert rejected(agent, V1, {"filter": "-bogus x"}).startswith("The export failed: find:")
    assert rejected(agent, V1, {"filter": "x" * 301}) == "filter must be 300 characters or fewer."
