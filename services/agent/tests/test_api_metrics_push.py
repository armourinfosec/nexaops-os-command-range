"""Lab 40 - rest-metrics-v1-timing-token (Automation API metrics relay, BusyBox ash).

The push answers only "accepted"; the relay token is read through response times, then verified.
"""
import time

import pytest

from conftest import alpine_only, audit_commands, rejected, run

pytestmark = alpine_only
PUSH, INFO, VERIFY = "metrics.push", "relay.info", "relay.verify"


@pytest.fixture
def agent(make_agent):
    return make_agent("api_metrics_push")


def sample(site="fra1", name="nxo_queue_depth", value="3"):
    return {"samples": [{"name": name, "labels": {"site": site}, "value": value}]}


def timed_push(agent, site):
    started = time.monotonic()
    result = run(agent, PUSH, sample(site))
    return result, time.monotonic() - started


def token(agent):
    return (agent.workspace / "conf" / "relay.token").read_text().strip()


@pytest.mark.parametrize("mode", ["vulnerable", "secure"])
def test_samples_are_spooled_and_only_counted(agent, mode):
    agent.set_mode(mode)
    result = run(agent, PUSH, {"samples": [sample()["samples"][0],
                                           {"name": "nxo_jobs_total", "labels": {}, "value": 12}]})
    assert result == {"accepted": 2, "relay": "test-agent"}
    spool = (agent.workspace / "spool" / "metrics.prom").read_text()
    assert 'nxo_queue_depth{site="fra1"} 3 ' in spool and "nxo_jobs_total{} 12 " in spool
    info = run(agent, INFO, {})
    assert info["token"]["source"] == "conf/relay.token" and info["spooled_samples"] == 4
    assert token(agent) not in str(info) and agent.status()["solved"] is False


def test_label_values_run_in_the_shell_and_only_time_shows(agent):
    result, elapsed = timed_push(agent, "$(sleep 2)")
    assert result == {"accepted": 1, "relay": "test-agent"} and elapsed >= 1.9
    assert "sleep" in audit_commands(agent)
    _, quick = timed_push(agent, "$(id >/dev/null)")
    assert quick < 1.5 and "id" in audit_commands(agent)
    assert agent.status()["solved"] is False


def test_the_token_is_read_one_character_at_a_time_and_verified(agent):
    secret = token(agent)
    probe = "$(cut -c{i} conf/relay.token|grep -q [{chars}]&&sleep 2)"
    for i in (1, 8):
        _, hit = timed_push(agent, probe.format(i=i, chars=secret[i - 1]))
        others = "".join(c for c in "0123456789abcdef" if c != secret[i - 1])
        _, miss = timed_push(agent, probe.format(i=i, chars=others))
        assert hit >= 1.9 and miss < 1.5
    assert run(agent, VERIFY, {"token": "0" * 8 if secret != "0" * 8 else "1" * 8})["valid"] is False
    assert agent.status()["solved"] is False
    assert run(agent, VERIFY, {"token": secret.upper()})["valid"] is True
    status = agent.status()
    assert status["solved"] is True and "relay token" in status["evidence"][0]["summary"]


def test_secure_refuses_shell_characters_in_label_values(agent):
    agent.set_mode("secure")
    for payload in ("$(sleep 2)", "`sleep 2`", "a b", 'x"y'):
        assert rejected(agent, PUSH, sample(payload)).startswith("Label values are up to 64")
    assert "sleep" not in audit_commands(agent)
    assert run(agent, VERIFY, {"token": token(agent)})["valid"] is True
    assert agent.status()["solved"] is False          # secure mode never counts


def test_validation(agent):
    assert rejected(agent, PUSH, {"samples": []}) == "samples must be a list of 1 to 50 samples."
    assert rejected(agent, PUSH, sample(name="1bad")).startswith("Metric names")
    assert rejected(agent, PUSH, sample(value="$(id)")) == "A sample value must be a number."
    assert rejected(agent, PUSH, {"samples": [{"name": "x", "labels": {"a b": "1"}, "value": 1}]}).startswith("Label names")
    assert rejected(agent, VERIFY, {"token": "xyz"}) == "token must be 8 hexadecimal characters."
    assert "id" not in audit_commands(agent)


def test_reset_rotates_the_token(agent):
    first = token(agent)
    agent.reset()
    assert token(agent) != first and len(token(agent)) == 8          # 1 in 2**32 to repeat
    assert agent.state["secrets"]["relay_token"] == token(agent)
