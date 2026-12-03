"""Lab 59 - graphql-deprecated-facts-chain (host facts import, dash): the hostname= value of an uploaded facts file is
checked by importFacts but pasted into a /bin/sh command line by the deprecated importHostFacts."""
import json

import pytest

from conftest import debian_only, rejected, run

pytestmark = debian_only
PAYLOAD = "hostname=127.0.0.1;cat conf/fleet-enrolment.key\nrole=web\n"


@pytest.fixture
def agent(make_agent):
    return make_agent("gql_host_facts")


def upload(agent, content: str) -> str:
    return run(agent, "facts.upload", {"content": content})["uploadId"]


def key(agent) -> str:
    return agent.state["secrets"]["enrolment_key"]


@pytest.mark.parametrize("mode", ["vulnerable", "secure"])
@pytest.mark.parametrize("operation", ["facts.import", "facts.import.legacy"])
def test_upload_and_import(agent, mode, operation):
    agent.set_mode(mode)
    stored = run(agent, "facts.upload", {"content": "# new host\nhostname=127.0.0.1\nrole = web\n\nsite=FRA1\n"})
    assert stored["uploadId"].startswith("FU-") and stored["hostname"] == "127.0.0.1"
    assert stored["keys"] == ["hostname", "role", "site"]
    result = run(agent, operation, {"uploadId": stored["uploadId"]})
    assert result["hostname"] == "127.0.0.1" and result["reachable"] is True
    assert result["facts"] == [{"key": "hostname", "value": "127.0.0.1"}, {"key": "role", "value": "web"},
                               {"key": "site", "value": "FRA1"}]
    assert any("1 received" in line for line in result["output"])
    assert agent.status()["solved"] is False


def test_upload_validation(agent):
    assert rejected(agent, "facts.upload", {"content": ""}) == "The facts file is empty."
    assert rejected(agent, "facts.upload", {"content": "role=web\n"}) == "The facts file needs a hostname= line."
    assert rejected(agent, "facts.upload", {"content": "Hostname=x\n"}).startswith("Line 1: write facts as key=value")
    assert rejected(agent, "facts.upload", {"content": "hostname x\n"}).startswith("Line 1: write facts")
    assert rejected(agent, "facts.upload", {"content": "hostname=" + "a" * 201}).startswith("Line 1: a value")
    assert rejected(agent, "facts.upload", {"content": "x=1\n" * 1100}) == "A facts file may be 4 KB at most."
    assert rejected(agent, "facts.upload", {"content": "hostname=a\n" + "x=1\n" * 40}) == \
        "A facts file may hold 40 facts at most."
    assert rejected(agent, "facts.import", {"uploadId": "FU-00000000"}) == "Unknown facts upload."
    assert rejected(agent, "facts.import.legacy", {"uploadId": "../conf/x"}) == "Unknown facts upload."


def test_the_current_import_checks_the_host_name(agent):
    stored = upload(agent, PAYLOAD)          # values are free text: the upload accepts it
    for mode in ("vulnerable", "secure"):
        agent.set_mode(mode)
        assert rejected(agent, "facts.import", {"uploadId": stored}).startswith("hostname must be a host name")


def test_the_deprecated_import_runs_the_stored_host_name_in_a_shell(agent):
    stored = upload(agent, PAYLOAD)
    assert agent.status()["solved"] is False                                # stored, nothing ran yet
    result = run(agent, "facts.import.legacy", {"uploadId": stored})
    assert key(agent) in result["output"]
    status = agent.status()
    assert status["solved"] is True and "fleet enrolment key" in status["evidence"][0]["summary"]


def test_secure_deprecated_import_validates_like_the_current_one(agent):
    agent.set_mode("secure")
    stored = upload(agent, PAYLOAD)
    assert rejected(agent, "facts.import.legacy", {"uploadId": stored}).startswith("hostname must be a host name")
    assert agent.status()["solved"] is False


def test_reset_rotates_the_key_and_keeps_the_sample_upload(agent):
    old = key(agent)
    upload(agent, PAYLOAD)
    agent.reset()
    assert key(agent) != old
    result = run(agent, "facts.import", {"uploadId": "FU-0c41d2e7"})
    assert result["hostname"] == "db-02.nexaops.internal" and key(agent) not in json.dumps(result)
