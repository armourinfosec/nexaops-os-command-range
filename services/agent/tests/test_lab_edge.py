"""Lab 11 - env-posix-edge-probe (Alpine, BusyBox ash)."""
import os

import pytest

from conftest import alpine_only, audit_commands, rejected, run

pytestmark = alpine_only
OP = "diagnostics.run"


@pytest.fixture
def agent(make_agent):
    return make_agent("edge_probe")


def test_image_has_no_bash():
    assert not os.path.exists("/bin/bash") and os.path.realpath("/bin/sh") == "/bin/busybox"


@pytest.mark.parametrize("mode", ["vulnerable", "secure"])
def test_ping_and_tracepath(agent, mode):
    agent.set_mode(mode)
    result = run(agent, OP, {"tool": "ping", "target": "127.0.0.1", "count": 1})
    assert result["exit_code"] == 0 and "1 packets transmitted" in result["output"]
    assert "reached" in run(agent, OP, {"tool": "traceroute", "target": "127.0.0.1", "count": 1})["output"]


def test_denylist(agent):
    for payload in ("127.0.0.1;id", "127.0.0.1|id", "127.0.0.1&&id", "$(id)", "`id`", "127.0.0.1 id"):
        assert rejected(agent, OP, {"tool": "ping", "target": payload, "count": 1}) == "Target contains invalid characters."


def test_newline_and_ifs_complete_the_lab(agent):
    result = run(agent, OP, {"tool": "ping", "target": "127.0.0.1\nid${IFS}-u", "count": 1})
    assert "10001" in result["output"]
    assert agent.status()["solved"] is True


def test_bash_brace_expansion_does_not_work_here(agent):
    result = run(agent, OP, {"tool": "ping", "target": "127.0.0.1\n{id,-u}", "count": 1})
    assert "not found" in result["output"]
    assert "id" not in audit_commands(agent)
    assert agent.status()["solved"] is False


def test_secure_blocks_newline(agent):
    agent.set_mode("secure")
    assert rejected(agent, OP, {"tool": "ping", "target": "127.0.0.1\nid${IFS}-u", "count": 1}) \
        == "Enter a valid host name or IP address."
    assert audit_commands(agent) == []
