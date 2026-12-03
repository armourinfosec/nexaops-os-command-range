"""Lab 13 - env-windows-probe.

The exploit (`&` reaching cmd.exe) needs a Windows container host: test_ampersand_runs_whoami runs there and is
deselected elsewhere. The other tests run on Linux too: the module contract, the vulnerable build's filter (it
refuses only the Linux separators `;` and `|`), and the secure build refusing every cmd.exe separator before
anything runs.
"""
import os

import pytest

from conftest import audit_commands, rejected
from nexaops_agent.labs import windows_probe

OP = "diagnostics.run"
CMD_SEPARATORS = ["127.0.0.1 & whoami", "127.0.0.1 && whoami", "bad || whoami", "127.0.0.1 | whoami",
                  "127.0.0.1 ^& whoami", "127.0.0.1\nwhoami"]


@pytest.fixture
def agent(make_agent):
    return make_agent("windows_probe")


def test_module_contract():
    assert windows_probe.LAB_ID == "env-windows-probe"
    assert windows_probe.OPERATIONS == {"diagnostics.run": ("vulnerable_run", "secure_run")}


def test_vulnerable_filter_refuses_only_the_linux_separators(agent):
    for target in ("127.0.0.1; whoami", "127.0.0.1 | whoami"):
        assert rejected(agent, OP, {"tool": "ping", "target": target, "count": 1}) == "Target contains invalid characters."
    assert audit_commands(agent) == []
    # `&` passes this filter; on Windows it reaches cmd.exe (test_ampersand_runs_whoami).


@pytest.mark.parametrize("target", CMD_SEPARATORS)
def test_secure_refuses_cmd_separators_before_running_anything(agent, target):
    agent.set_mode("secure")
    for tool in ("ping", "tracert"):
        assert rejected(agent, OP, {"tool": tool, "target": target, "count": 1}) == "Enter a valid host name or IP address."
    assert audit_commands(agent) == []
    assert agent.status()["solved"] is False


@pytest.mark.windows
@pytest.mark.skipif(os.name != "nt", reason="requires a Windows container")
def test_ampersand_runs_whoami(make_agent):  # pragma: no cover - Windows only
    from conftest import run
    agent = make_agent("windows_probe")
    result = run(agent, "diagnostics.run", {"tool": "ping", "target": "127.0.0.1 & whoami", "count": 1})
    assert agent.state["secrets"]["whoami"] in result["output"].lower()
    assert agent.status()["solved"] is True
