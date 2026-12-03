"""Lab 17 rest-traceroute-content-type, end to end through the NexaOps port (the gateway) with the operator's key.

Resets the lab in vulnerable mode, checks that JSON bodies are schema-checked, sends the walkthrough's form body
(which skips the check) and waits for the worker to report the lab solved, then replays the form and XML bodies
against the secure build and leaves the lab reset in vulnerable mode.
"""
from __future__ import annotations

from conftest import secure_then_restore

LAB = "rest-traceroute-content-type"
URL = "/api/v2/diagnostics/traceroute"


def test_lab17_rest_traceroute_content_type(api, academy):
    academy.fresh(LAB)

    ok = api.post(URL, json={"target": "app-01.nexaops.internal", "max_hops": 2})
    assert ok.status_code == 200, ok.text
    assert any("traceroute to app-01.nexaops.internal" in line for line in ok.json()["output"])
    checked = api.post(URL, json={"target": "127.0.0.1;whoami", "max_hops": 1})
    assert checked.status_code == 422 and checked.json()["error"]["code"] == "validation_failed"
    content = api.get("/api/openapi.json", auth=False).json()["paths"]["/v2/diagnostics/traceroute"]["post"][
        "requestBody"]["content"]
    assert "application/x-www-form-urlencoded" in content and "application/xml" in content
    assert not academy.status(LAB)["agent_solved"]

    exploit = api.post(URL, data={"target": "127.0.0.1;whoami", "max_hops": "1"})   # a URL-encoded form
    assert exploit.status_code == 200, exploit.text
    assert "svc-agent" in exploit.json()["output"]
    academy.wait_solved(LAB, 10)

    def replay():
        form = api.post(URL, data={"target": "127.0.0.1;whoami", "max_hops": "1"})
        assert form.status_code == 400 and "host name" in form.json()["error"]["message"]
        xml = api.post(URL, data=b"<traceroute><target>127.0.0.1|whoami</target><max_hops>1</max_hops></traceroute>",
                       headers={"Content-Type": "application/xml"})
        assert xml.status_code == 400 and "host name" in xml.json()["error"]["message"]

    def still_works():
        again = api.post(URL, data={"target": "db-01.nexaops.internal", "max_hops": "2"})
        assert again.status_code == 200
        assert any("traceroute to db-01.nexaops.internal" in line for line in again.json()["output"])

    secure_then_restore(academy, LAB, replay, still_works=still_works)
