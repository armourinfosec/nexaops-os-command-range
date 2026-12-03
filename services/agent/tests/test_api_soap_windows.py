"""Lab 29 - soap-windows-service-soap12. The site-token test runs only on a Windows container host."""
import os

import pytest

from nexaops_agent.labs import soap_windows_service


def test_module_contract():
    assert soap_windows_service.LAB_ID == "soap-windows-service-soap12"
    assert soap_windows_service.OPERATIONS == {"services.status": ("vulnerable_status", "secure_status")}
    assert soap_windows_service.SERVICE_RE.fullmatch("Spooler")
    assert not soap_windows_service.SERVICE_RE.fullmatch("Spooler & echo %NEXAOPS_SITE_TOKEN%")


@pytest.mark.windows
@pytest.mark.skipif(os.name != "nt", reason="requires a Windows container")
def test_site_token_expands_in_service_name(make_agent):  # pragma: no cover - Windows only
    from conftest import rejected, run
    agent = make_agent("soap_windows_service")
    token = agent.state["secrets"]["site_token"]
    normal = run(agent, "services.status", {"serviceName": "EventLog"})
    assert normal["state"] == "RUNNING" and token not in " ".join(normal["output"])
    assert agent.status()["solved"] is False
    result = run(agent, "services.status", {"serviceName": "EventLog & echo %NEXAOPS_SITE_TOKEN%"})
    assert token in result["output"]
    assert agent.status()["solved"] is True
    agent.reset()
    agent.set_mode("secure")
    message = rejected(agent, "services.status", {"serviceName": "EventLog & echo %NEXAOPS_SITE_TOKEN%"})
    assert message.startswith("serviceName must be a Windows service name")
    assert run(agent, "services.status", {"serviceName": "EventLog"})["state"] == "RUNNING"
    assert agent.status()["solved"] is False
