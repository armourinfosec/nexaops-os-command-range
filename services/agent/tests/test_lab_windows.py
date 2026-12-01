"""Lab 13 - env-windows-probe. Runs only on a Windows container host."""
import os

import pytest

from nexaops_agent.labs import windows_probe


def test_module_contract():
    assert windows_probe.LAB_ID == "env-windows-probe"
    assert windows_probe.OPERATIONS == {"diagnostics.run": ("vulnerable_run", "secure_run")}


@pytest.mark.windows
@pytest.mark.skipif(os.name != "nt", reason="requires a Windows container")
def test_ampersand_runs_whoami(make_agent):  # pragma: no cover - Windows only
    from conftest import run
    agent = make_agent("windows_probe")
    result = run(agent, "diagnostics.run", {"tool": "ping", "target": "127.0.0.1 & whoami", "count": 1})
    assert agent.state["secrets"]["whoami"] in result["output"].lower()
    assert agent.status()["solved"] is True
