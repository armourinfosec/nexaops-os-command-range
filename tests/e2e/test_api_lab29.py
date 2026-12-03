"""Lab 29 soap-windows-service-soap12, through the NexaOps port (the gateway) on a Linux host.

The Windows monitoring agent needs a Windows container host, so on Linux the lab is reported unavailable, like
lab 13. The service itself is part of NexaOps and still answers: its WSDL is served, a SOAP 1.1 envelope gets a
VersionMismatch fault, and a SOAP 1.2 call gets a Receiver fault saying the agent is not available. Nothing
solves the lab here; the exploit itself is covered by services/agent/tests/test_api_soap_windows.py on Windows.
"""
from __future__ import annotations

LAB = "soap-windows-service-soap12"
NS = "urn:nexaops:agent:windows:v1"
ACTION = f"{NS}/GetServiceStatus"
BODY = ("<t:GetServiceStatus><t:serviceName>EventLog &amp; echo %NEXAOPS_SITE_TOKEN%</t:serviceName>"
        "</t:GetServiceStatus>")


def test_lab29_soap_windows_service_soap12_on_linux(api, academy):
    state = academy.status(LAB)
    assert state["deployed"] is False
    assert state["progress_status"] == "unavailable" or not state["agent_online"]

    wsdl = api.get("/soap/WindowsAgent?wsdl", auth=False)
    assert wsdl.status_code == 200 and "<soap12:binding" in wsdl.text
    assert "/soap/WindowsAgent\"/>" in wsdl.text and f'soapAction="{ACTION}"' in wsdl.text

    v11 = api.soap("WindowsAgent", NS, BODY, action=ACTION)
    assert v11.status_code == 500 and "<faultcode>soap:VersionMismatch</faultcode>" in v11.text
    assert "WindowsAgent accepts SOAP 1.2 only." in v11.text

    v12 = api.soap("WindowsAgent", NS, BODY, action=ACTION, version="1.2")
    assert v12.status_code == 500 and v12.headers["Content-Type"].startswith("application/soap+xml")
    assert "<soap:Value>soap:Receiver</soap:Value>" in v12.text and "not available in this deployment" in v12.text

    denied = api.soap("WindowsAgent", NS, BODY, action=ACTION, version="1.2", password="nxo_live_wrong")
    assert denied.status_code == 500 and "Authentication failed" in denied.text
    assert not academy.status(LAB)["agent_solved"]
