"""Lab 21 rest-check-method-override, end to end through the NexaOps port (the gateway) with the API key from My
account: a host stored through POST + X-HTTP-Method-Override: PATCH runs when the check is run later.

The lab reset restores the four seeded checks, so the check changed here is back to its original host afterwards.
"""
from __future__ import annotations

from conftest import secure_then_restore

LAB = "rest-check-method-override"
PAYLOAD = "127.0.0.1 22;whoami #"
OVERRIDE = {"X-HTTP-Method-Override": "PATCH"}


def test_lab21_rest_check_method_override(api, academy):
    academy.fresh(LAB)

    def patch(body):
        return api.request("PATCH", "/api/v2/checks/102", json=body)

    def override(body):
        return api.post("/api/v2/checks/102", json=body, headers=OVERRIDE)

    def run_check():
        response = api.post("/api/v2/checks/102/run")
        assert response.status_code == 200, response.text
        return response.json()

    checks = api.get("/api/v2/checks")
    assert checks.status_code == 200 and [c["id"] for c in checks.json()["items"]] == [101, 102, 103, 104]
    assert api.get("/api/v2/checks", auth=False).status_code == 401
    assert run_check()["status"] == "up"
    spec = api.get("/api/openapi.json", auth=False).json()
    assert "X-HTTP-Method-Override" in spec["paths"]["/v2/checks/{id}"]["patch"]["description"]

    refused = patch({"host": PAYLOAD})
    assert refused.status_code == 422 and refused.json()["error"]["code"] == "validation_failed"
    changed = patch({"host": "db-02.nexaops.internal", "port": 5432})
    assert changed.status_code == 200 and changed.json()["host"] == "db-02.nexaops.internal"
    assert run_check()["status"] == "up"

    stored = override({"host": PAYLOAD})
    assert stored.status_code == 200 and stored.json()["host"] == PAYLOAD
    assert not academy.status(LAB)["agent_solved"], "storing the check must not solve the lab"
    assert "svc-agent" in run_check()["output"]
    academy.wait_solved(LAB, 10)

    def replay():
        blocked = override({"host": PAYLOAD})
        assert blocked.status_code == 400 and "host name" in blocked.json()["error"]["message"]
        assert "svc-agent" not in run_check()["output"]

    def still_works():
        assert patch({"host": "db-02.nexaops.internal", "port": 5432}).status_code == 200
        assert run_check()["status"] == "up"

    secure_then_restore(academy, LAB, replay, still_works=still_works)
