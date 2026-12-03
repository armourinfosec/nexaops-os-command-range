"""Lab 31 - graphql-dns-introspection (ops console GraphQL dnsLookup, dash)."""
import pytest

from conftest import FLEET_HOST, audit_commands, debian_only, needs_fleet, rejected, run

pytestmark = debian_only
OP = "gql.dns"


@pytest.fixture
def agent(make_agent):
    return make_agent("gql_dns_lookup")


def test_module_contract():
    from nexaops_agent.labs import gql_dns_lookup
    assert gql_dns_lookup.LAB_ID == "graphql-dns-introspection"
    assert gql_dns_lookup.OPERATIONS == {OP: ("vulnerable_lookup", "secure_lookup")}


@pytest.mark.parametrize("mode", ["vulnerable", "secure"])
def test_lookup_runs_nslookup(agent, mode):
    agent.set_mode(mode)
    result = run(agent, OP, {"name": "db-01.nexaops.internal", "type": "a"})
    assert result["name"] == "db-01.nexaops.internal" and result["type"] == "A"
    assert result["answers"] and result["resolver"]
    assert agent.status()["solved"] is False


@needs_fleet
@pytest.mark.parametrize("mode", ["vulnerable", "secure"])
def test_lookup_resolves_a_fleet_host(agent, mode):
    agent.set_mode(mode)
    result = run(agent, OP, {"name": FLEET_HOST})
    assert result["exit_code"] == 0 and any("Address" in line for line in result["answers"])


@pytest.mark.parametrize("payload", ["db-01.nexaops.internal;whoami", "db-01.nexaops.internal|whoami",
                                     "db-01.nexaops.internal\nwhoami", "$(whoami).nexaops.internal"])
def test_name_argument_completes_the_lab(agent, payload):
    result = run(agent, OP, {"name": payload})
    assert any("svc-agent" in line for line in result["answers"])
    status = agent.status()
    assert status["solved"] is True and "dnsLookup" in status["evidence"][0]["summary"]


def test_secure_blocks_the_payload(agent):
    agent.set_mode("secure")
    assert rejected(agent, OP, {"name": "db-01.nexaops.internal;whoami"}) == "name must be a host name or IP address."
    assert rejected(agent, OP, {"name": "$(whoami).nexaops.internal"}) == "name must be a host name or IP address."
    assert rejected(agent, OP, {"name": "-debug"}) == "name must be a host name or IP address."
    assert "whoami" not in audit_commands(agent)
    assert agent.status()["solved"] is False


def test_validation(agent):
    assert rejected(agent, OP, {"name": ""}) == "name must be a host name or IP address."
    assert rejected(agent, OP, {"name": "db-01", "type": "A;whoami"}).startswith("type must be one of A, AAAA")
    assert "whoami" not in audit_commands(agent)
