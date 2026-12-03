"""Lab 36 - graphql-host-logfiles-nested-args (find options through a nested field argument, no shell)."""
import pytest

from conftest import audit_commands, debian_only, rejected, run

pytestmark = debian_only
PAYLOAD = "*.log -exec id ;"


@pytest.fixture
def agent(make_agent):
    return make_agent("gql_host_logfiles")


@pytest.mark.parametrize("mode", ["vulnerable", "secure"])
def test_list_log_files(agent, mode):
    agent.set_mode(mode)
    listed = run(agent, "files.list", {"host": "web-01", "namePattern": "*.log"})
    assert listed["files"] == ["auth.log", "nginx/access.log", "nginx/error.log"] and listed["count"] == 3
    rotated = run(agent, "files.list", {"host": "db-01", "namePattern": "*.1"})["files"]
    assert rotated == ["auth.log.1", "postgresql/postgresql.log.1", "syslog.1"]
    assert run(agent, "files.list", {"host": "web-01", "namePattern": ""})["count"] == 3     # default *.log
    assert audit_commands(agent) == [] and agent.status()["solved"] is False


def test_every_inventory_host_has_logs(agent):
    from nexaops_agent.seeddata import HOSTS

    for name, *_ in HOSTS:
        assert "syslog" in run(agent, "files.list", {"host": name, "namePattern": "syslog"})["files"]


def test_find_actions_run_a_program(agent):
    listed = run(agent, "files.list", {"host": "web-01", "namePattern": PAYLOAD})
    assert listed["files"] and all(line.startswith("uid=10001(svc-agent)") for line in listed["files"])
    assert "id" in audit_commands(agent)
    status = agent.status()
    assert status["solved"] is True and "log file name pattern" in status["evidence"][0]["summary"]


@pytest.mark.parametrize("pattern", ["*.log -exec id ; -quit", "*.log -execdir id ;", "syslog -o -name auth.log -exec id ;"])
def test_other_forms(agent, pattern):
    run(agent, "files.list", {"host": "web-01", "namePattern": pattern})
    assert "id" in audit_commands(agent) and agent.status()["solved"] is True


def test_secure_blocks_the_options(agent):
    agent.set_mode("secure")
    for pattern in (PAYLOAD, "-exec id ;", "*.log -delete", "-fprint x", "a b"):
        assert rejected(agent, "files.list", {"host": "web-01", "namePattern": pattern}) == \
            "namePattern must be one file name pattern such as *.log or nginx-*.gz."
    assert run(agent, "files.list", {"host": "web-01", "namePattern": "access.*"})["files"] == \
        ["nginx/access.log", "nginx/access.log.1"]
    assert "id" not in audit_commands(agent) and agent.status()["solved"] is False


def test_validation(agent):
    assert rejected(agent, "files.list", {"host": "../etc", "namePattern": "*"}) == "host must be an inventory host name."
    assert rejected(agent, "files.list", {"host": "-x", "namePattern": "*"}) == "host must be an inventory host name."
    assert rejected(agent, "files.list", {"host": "unknown-99", "namePattern": "*"}).startswith(
        "The log index could not be read:")
