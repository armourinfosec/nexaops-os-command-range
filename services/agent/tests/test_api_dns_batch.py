"""Lab 22 - rest-batch-dns-blind (Automation API DNS lookups, dash)."""
import pytest

from conftest import FLEET_HOST, audit_commands, debian_only, needs_fleet, rejected, run

pytestmark = debian_only
OP = "dns.lookup"


@pytest.fixture
def agent(make_agent):
    return make_agent("api_dns_batch")


@pytest.mark.parametrize("mode", ["vulnerable", "secure"])
def test_lookup_is_accepted_and_says_nothing_else(agent, mode):
    agent.set_mode(mode)
    result = run(agent, OP, {"name": "db-01.nexaops.internal", "type": "mx"})
    assert set(result) == {"id", "accepted", "resolved", "duration_ms"} and result["accepted"] is True
    assert result["id"].startswith("lkp_") and result["duration_ms"] < 4000
    assert agent.status()["solved"] is False


@needs_fleet
@pytest.mark.parametrize("mode", ["vulnerable", "secure"])
def test_lookup_resolves_fleet_host(agent, mode):
    agent.set_mode(mode)
    assert run(agent, OP, {"name": FLEET_HOST, "type": "A"})["resolved"] is True


@pytest.mark.parametrize("payload", ["db-01.nexaops.internal;sleep 5", "x$(sleep 5)", "x|sleep 5",
                                     "x\nsleep 5"])
def test_time_based_detection_completes_the_lab(agent, payload):
    result = run(agent, OP, {"name": payload, "type": "A"})
    assert result["duration_ms"] >= 4000
    status = agent.status()
    assert status["solved"] is True and "queued DNS lookup" in status["evidence"][0]["summary"]


def test_short_delay_does_not_count(agent):
    run(agent, OP, {"name": "x;sleep 1", "type": "A"})
    assert "sleep" in audit_commands(agent)
    assert agent.status()["solved"] is False


def test_secure_blocks_the_payload(agent):
    agent.set_mode("secure")
    assert rejected(agent, OP, {"name": "db-01.nexaops.internal;sleep 5"}) == "name must be a host name or IP address."
    assert rejected(agent, OP, {"name": "-port=5353 x"}) == "name must be a host name or IP address."
    assert "sleep" not in audit_commands(agent)
    assert agent.status()["solved"] is False


def test_validation(agent):
    assert rejected(agent, OP, {"name": ""}) == "name must be a host name or IP address."
    assert rejected(agent, OP, {"name": "x", "type": "AXFR"}) == "type must be one of A, AAAA, MX, TXT."
    assert rejected(agent, OP, {"name": "x", "type": "A;sleep 5"}) == "type must be one of A, AAAA, MX, TXT."
