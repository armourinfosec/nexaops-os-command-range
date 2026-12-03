"""Lab 20 - rest-host-export-fields-bash (field selection reaches bash; brace expansion beats the filter)."""
import pytest

from conftest import audit_commands, debian_only, rejected, run
from nexaops_agent.core import OpContext

pytestmark = debian_only
OP = "hosts.export"
PAYLOAD = "hostname,`{cat,conf/export.key}`"


@pytest.fixture
def agent(make_agent):
    return make_agent("api_host_export")


@pytest.mark.parametrize("mode", ["vulnerable", "secure"])
def test_export(agent, mode):
    agent.set_mode(mode)
    result = run(agent, OP, {"fields": "address,hostname", "sort": "hostname"})
    lines = result["content"].splitlines()
    assert result["columns"] == ["hostname", "address"] and lines[0] == "hostname,address"
    assert lines[1] == "app-01,10.20.1.11" and result["rows"] == 24
    assert result["signature"].startswith("sha256=") and len(result["signature"]) == 71
    default = run(agent, OP, {})
    assert default["columns"] == ["hostname", "address", "site", "status"]
    assert agent.status()["solved"] is False


def test_both_modes_produce_the_same_file(tmp_path):
    from nexaops_agent.core import Agent

    vulnerable = Agent("api_host_export", workspace=tmp_path / "a", name="a")
    secure = Agent("api_host_export", workspace=tmp_path / "b", name="b")
    secure.set_mode("secure")
    for params in ({"fields": "site,hostname,status", "sort": "site"}, {"fields": "owner,os,role", "sort": "os"},
                   {"fields": "fqdn,environment,hostname,hostname", "sort": "environment"}):
        assert run(vulnerable, OP, params)["content"] == run(secure, OP, params)["content"]


def test_unknown_fields_reach_cut(agent):
    message = rejected(agent, OP, {"fields": "hostname,ip"})
    assert message.startswith("The export failed: cut: invalid field value") and "ip" in message


def test_filter_removes_separators_and_expansions(agent):
    for fields in ("hostname,2;id", "hostname,2|id", "hostname,$(id)", "hostname,2&id", "hostname,`id>x`",
                   "hostname,2\nid", "hostname,2 id"):
        assert rejected(agent, OP, {"fields": fields}).startswith("The export failed:")
    assert "id" not in audit_commands(agent)
    key = agent.state["secrets"]["export_key"]
    message = rejected(agent, OP, {"fields": "hostname,`cat conf/export.key`"})
    assert key not in message
    assert agent.status()["solved"] is False


def test_brace_expansion_returns_the_export_key(agent):
    key = agent.state["secrets"]["export_key"]
    message = rejected(agent, OP, {"fields": PAYLOAD, "sort": "hostname"})
    assert message.startswith("The export failed: cut: invalid field value") and key in message
    status = agent.status()
    assert status["solved"] is True and "export key" in status["evidence"][0]["summary"]


def test_same_payload_under_dash_does_not_leak(agent):
    from nexaops_agent.labs.api_host_export import command_for

    key = agent.state["secrets"]["export_key"]
    ctx = OpContext(agent, "dash-check", "t", "interactive")
    res = ctx.shell(command_for("1,`{cat,conf/export.key}`", 1).replace("set -o pipefail; ", ""), shell="/bin/sh",
                    timeout=5)
    assert "{cat,conf/export.key}: not found" in res.stderr and key not in res.output


def test_secure_allowlists_field_names(agent):
    agent.set_mode("secure")
    assert rejected(agent, OP, {"fields": PAYLOAD}).startswith("Unknown field '`{cat'. Fields: hostname, fqdn,")
    assert rejected(agent, OP, {"fields": "hostname,ip"}).startswith("Unknown field 'ip'.")
    assert agent.status()["solved"] is False


def test_validation(agent):
    assert rejected(agent, OP, {"fields": "hostname", "sort": "id"}).startswith("sort must be one of: hostname,")
    assert rejected(agent, OP, {"fields": "hostname", "sort": "site"}) == "sort must be one of the exported fields."
    assert rejected(agent, OP, {"fields": "x" * 201}) == "fields must be 200 characters or fewer."
