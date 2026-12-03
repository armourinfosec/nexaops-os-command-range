"""Lab 55 - graphql-smtp-probe-alias-oracle (ops console mail gateway, dash, OpenBSD netcat).

probeSmtp answers only open true/false; the relay credential is read one bit per probe, then verified.
"""
import pytest

from conftest import audit_commands, debian_only, rejected, run

pytestmark = debian_only
PROBE, RELAY, VERIFY = "smtp.probe", "smtp.relay", "smtp.verify"


@pytest.fixture
def agent(make_agent):
    return make_agent("gql_smtp_probe")


def secret(agent):
    return (agent.workspace / "conf" / "smtp-relay.pass").read_text().strip()


def is_open(agent, host):
    return run(agent, PROBE, {"host": host})["open"]


@pytest.mark.parametrize("mode", ["vulnerable", "secure"])
def test_probe_answers_only_open_or_closed(agent, mode):
    agent.set_mode(mode)
    result = run(agent, PROBE, {"host": "127.0.0.1"})
    assert result["open"] is False and result["port"] == 25 and result["host"] == "127.0.0.1"
    assert set(result) == {"host", "port", "open", "checked_at", "gateway"}
    info = run(agent, RELAY, {})
    assert info["credential"]["source"] == "conf/smtp-relay.pass" and info["port"] == 25
    assert secret(agent) not in str(info) and agent.status()["solved"] is False


def test_the_host_runs_in_dash_and_only_the_exit_status_shows(agent):
    assert is_open(agent, "x;true #") is True
    assert is_open(agent, "x;false #") is False
    result = run(agent, PROBE, {"host": "x;id;true #"})
    assert result["open"] is True and "uid=" not in str(result)          # output is discarded
    assert "id" in audit_commands(agent)
    assert agent.status()["solved"] is False


def test_one_alias_per_candidate_reads_a_character(agent):
    value = secret(agent)
    for position in (1, 8):
        hits = [c for c in "0123456789abcdef"
                if is_open(agent, f"x;[ $(cut -c{position} conf/smtp-relay.pass) = {c} ] #")]
        assert hits == [value[position - 1]]
    assert len(f"x;[ $(cut -c1 conf/smtp-relay.pass) = a ] #") <= 64


def test_verify_solves_only_with_the_right_credential(agent):
    value = secret(agent)
    wrong = "0" * 8 if value != "0" * 8 else "1" * 8
    assert run(agent, VERIFY, {"secret": wrong})["valid"] is False
    assert agent.status()["solved"] is False
    assert run(agent, VERIFY, {"secret": value.upper()})["valid"] is True
    status = agent.status()
    assert status["solved"] is True and "relay credential" in status["evidence"][0]["summary"]


def test_secure_refuses_anything_but_a_host(agent):
    agent.set_mode("secure")
    for payload in ("x;true #", "127.0.0.1;id", "$(id)", "-e/bin/sh", "a b"):
        assert rejected(agent, PROBE, {"host": payload}) == "host must be a host name or IP address."
    assert "id" not in audit_commands(agent)
    assert run(agent, VERIFY, {"secret": secret(agent)})["valid"] is True
    assert agent.status()["solved"] is False          # secure mode never counts


def test_validation(agent):
    assert rejected(agent, PROBE, {"host": ""}) == "host must be a host name or IP address."
    assert rejected(agent, PROBE, {"host": "x" * 65}) == "host must be at most 64 characters."
    assert rejected(agent, VERIFY, {"secret": "xyz"}) == "secret must be 8 hexadecimal characters."
    assert rejected(agent, VERIFY, {"secret": "0123456g"}) == "secret must be 8 hexadecimal characters."


def test_reset_rotates_the_credential(agent):
    first = secret(agent)
    agent.reset()
    assert secret(agent) != first and len(secret(agent)) == 8          # 1 in 2**32 to repeat
    assert agent.state["secrets"]["relay_credential"] == secret(agent)
