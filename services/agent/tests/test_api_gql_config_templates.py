"""Lab 62 - graphql-config-template-upload-chain (renderConfigTemplate with a file library name; BusyBox ash)."""
import os

import pytest

from conftest import alpine_only, audit_commands, rejected, run

pytestmark = alpine_only
RENDER = "templates.render"
TEMPLATE = "server {\n  server_name {{fqdn}};\n  # {{host}} at {{site}}\n}\n"
PAYLOAD = "t$(cd conf&&cat template-signing.key).tmpl"


@pytest.fixture
def agent(make_agent):
    return make_agent("gql_config_templates")


def key(agent) -> str:
    return (agent.workspace / "conf" / "template-signing.key").read_text().strip()


def render(agent, name, content=TEMPLATE, **extra):
    params = {"documentId": "41", "name": name, "content": content, "host": "app-01",
              "fqdn": "app-01.nexaops.internal", "site": "FRA1", **extra}
    return run(agent, RENDER, params)


def test_module_contract():
    from nexaops_agent.labs import gql_config_templates
    assert gql_config_templates.LAB_ID == "graphql-config-template-upload-chain"
    assert set(gql_config_templates.OPERATIONS) == {RENDER}
    assert os.path.realpath("/bin/sh").endswith("busybox")


@pytest.mark.parametrize("mode", ["vulnerable", "secure"])
def test_a_template_is_rendered_for_a_host(agent, mode):
    agent.set_mode(mode)
    result = render(agent, "nginx-site.conf")
    assert result["exitCode"] == 0 and result["template"] == "nginx-site.conf" and result["host"] == "app-01"
    assert result["output"] == "server {\n  server_name app-01.nexaops.internal;\n  # app-01 at FRA1\n}\n"
    assert not agent.status()["solved"]


def test_request_rules(agent):
    for extra, message in (({"name": "a.sh"}, ".tmpl or .conf"), ({"name": "x/a.tmpl"}, "not valid"),
                           ({"name": ".a.tmpl"}, "not valid"), ({"name": "x" * 117 + ".tmpl"}, "1 to 120"),
                           ({"host": "app-01;id"}, "managed host"), ({"documentId": "a1"}, "document number"),
                           ({"content": "x" * (64 * 1024 + 1)}, "64 KB")):
        params = {"documentId": "41", "name": "a.tmpl", "content": TEMPLATE, "host": "app-01",
                  "fqdn": "app-01.nexaops.internal", "site": "FRA1", **extra}
        assert message in rejected(agent, RENDER, params)


def test_the_file_name_is_expanded_by_the_shell(agent):
    home = render(agent, "t$HOME.tmpl")
    assert home["exitCode"] != 0 and f"templates/t{agent.workspace}.tmpl" in home["output"]
    listing = render(agent, "t$(ls conf).tmpl")
    assert "render.conf" in listing["output"] and "template-signing.key" in listing["output"]
    assert not agent.status()["solved"]
    result = render(agent, PAYLOAD)
    assert f"templates/t{key(agent)}.tmpl: No such file or directory" in result["output"]
    status = agent.status()
    assert status["solved"] and "renderConfigTemplate" in status["evidence"][0]["summary"]


def test_whoami_in_a_file_name_runs(agent):
    result = render(agent, "t$(whoami).tmpl")
    assert "whoami" in audit_commands(agent) and "templates/tsvc-agent.tmpl" in result["output"]


def test_secure_blocks(agent):
    agent.set_mode("secure")
    for name in (PAYLOAD, "t$(whoami).tmpl", "t$HOME.tmpl", 'a"b.tmpl'):
        result = render(agent, name)
        assert result["exitCode"] == 0 and result["template"] == name and "app-01.nexaops.internal" in result["output"]
        assert key(agent) not in result["output"]
    assert "whoami" not in audit_commands(agent) and "cat" not in audit_commands(agent)
    assert not agent.status()["solved"]


def test_reset_rotates_the_key(agent):
    before = key(agent)
    render(agent, "nginx-site.conf")
    agent.reset()
    assert key(agent) != before and key(agent).startswith("tpk-") and len(key(agent)) == 28
    assert list((agent.workspace / "templates").iterdir()) == []
