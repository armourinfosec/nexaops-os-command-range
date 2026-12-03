"""Lab 58 - graphql-resolver-test-dig-options (ops console resolver tests, Debian, dig with an argument vector)."""
import pytest

from conftest import audit_commands, debian_only, rejected, run

pytestmark = debian_only
OP = "resolver.test"
EXPLOIT = "-fconf/resolver.tsig"


@pytest.fixture
def agent(make_agent, monkeypatch):
    from nexaops_agent.labs import gql_resolver_test

    # The tests run without a network: the loopback resolver refuses at once, and dig still prints each query.
    monkeypatch.setattr(gql_resolver_test, "_nameserver", lambda: "127.0.0.1")
    return make_agent("gql_resolver_test")


def server(agent):
    return run(agent, "resolver.list", {})["resolvers"][0]


def resolver_test(agent, options=None, name="web-01.nexaops.internal", signed=False, **kw):
    return run(agent, OP, {"name": name, "server": kw.get("server", "core-fra1"), "options": options or [],
                           "signed": signed})


@pytest.mark.parametrize("mode", ["vulnerable", "secure"])
def test_a_resolver_test_runs_dig_and_returns_its_answer(agent, mode):
    agent.set_mode(mode)
    resolver = server(agent)
    assert resolver["name"] == "core-fra1" and resolver["key_file"] == "conf/resolver.tsig"
    result = resolver_test(agent, ["+tcp", "-t", "MX"])
    assert result["command"] == f"dig +time=1 +tries=1 +tcp -t MX @{resolver['address']} web-01.nexaops.internal"
    assert result["output"] and result["exit_code"] is not None and result["server"] == resolver["address"]
    signed = resolver_test(agent, ["+nocookie"], signed=True, server=resolver["address"])
    assert signed["command"].startswith("dig +time=1 +tries=1 -k conf/resolver.tsig +nocookie @")
    secret = agent.state["secrets"]["tsig_secret"]
    assert not any(secret in line for line in result["output"] + signed["output"])
    assert agent.status()["solved"] is False


@pytest.mark.parametrize("mode", ["vulnerable", "secure"])
def test_name_server_and_list_are_checked(agent, mode):
    agent.set_mode(mode)
    assert rejected(agent, OP, {"name": "a;b", "server": "core-fra1"}) == \
        "name must be a DNS name, for example web-01.nexaops.internal."
    assert rejected(agent, OP, {"name": "web-01", "server": "8.8.8.8"}).startswith(
        "server must be one of the resolvers listed by resolvers")
    assert rejected(agent, OP, {"name": "web-01", "server": "core-fra1", "options": ["+tcp"] * 7}).startswith(
        "options holds at most 6 dig settings")


def test_the_resolver_test_policy_of_the_vulnerable_build(agent):
    for options, message in ((["-f", "conf/resolver.tsig"], "Resolver test policy: -f is not allowed"),
                             (["-k", "conf/resolver.tsig"], "Resolver test policy: -k is not allowed"),
                             (["-y", "hmac-sha256:x:YWJj"], "Resolver test policy: -y is not allowed"),
                             (["tcp"], "options holds at most"), (["+tcp now"], "options holds at most"),
                             (["-t", "MX;id"], "The value 'MX;id' is not allowed."),
                             (["-t"], "-t needs a value as the next setting.")):
        assert rejected(agent, OP, {"name": "web-01", "server": "core-fra1", "options": options}).startswith(
            message), options
    assert agent.status()["solved"] is False


def test_an_attached_batch_file_returns_the_tsig_secret(agent):
    secret = agent.state["secrets"]["tsig_secret"]
    assert len(secret) == 44 and secret.endswith("=")
    result = resolver_test(agent, [EXPLOIT])
    assert any(f'secret "{secret}";' in line for line in result["output"]), result["output"]
    status = agent.status()
    assert status["solved"] is True and "TSIG secret" in status["evidence"][0]["summary"]
    assert audit_commands(agent) == []


def test_the_seeded_settings_file_is_not_the_secret(agent):
    result = resolver_test(agent, ["-fconf/resolvers.conf"])
    assert any("tsig-key resolver-test" in line for line in result["output"])
    assert agent.status()["solved"] is False


def test_secure_build_accepts_exact_settings_only(agent):
    agent.set_mode("secure")
    for options in ([EXPLOIT], ["-kconf/resolver.tsig"], ["-tMX"], ["+time=5"], ["-f", "conf/resolver.tsig"]):
        assert rejected(agent, OP, {"name": "web-01", "server": "core-fra1", "options": options}).startswith(
            "Unsupported setting"), options
    assert rejected(agent, OP, {"name": "web-01", "server": "core-fra1", "options": ["-t", "-fx"]}).startswith(
        "-t needs a record type")
    assert resolver_test(agent, ["+short", "-t", "aaaa", "-c", "IN"])["command"].endswith("+short -t aaaa -c IN @"
                                                                                 + server(agent)["address"]
                                                                                 + " web-01.nexaops.internal")
    assert agent.status()["solved"] is False


def test_reset_rotates_the_secret(agent):
    first = agent.state["secrets"]["tsig_secret"]
    agent.reset()
    second = agent.state["secrets"]["tsig_secret"]
    assert second != first and second in (agent.workspace / "conf" / "resolver.tsig").read_text()
