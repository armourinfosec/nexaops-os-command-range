"""Lab 18 rest-v1-log-export-find, end to end through the NexaOps port (the gateway) with the operator's API key.

Resets the lab in vulnerable mode, checks the typed v2 export and that the retired v1 endpoint still answers
(documented only in the v1 reference), sends the walkthrough's find -exec filter and waits for the worker to
report the lab solved, then replays it against the secure build and leaves the lab reset in vulnerable mode.
"""
from __future__ import annotations

from conftest import secure_then_restore

LAB = "rest-v1-log-export-find"
EXPLOIT = "-name api.log -exec id ;"
FILTER_HELP = "filter supports -name, -iname, -mtime, -size and -type f only."


def test_lab18_rest_v1_log_export_find(api, academy):
    academy.fresh(LAB)

    def v1(value):
        return api.get("/api/v1/logs/export", params={"filter": value}, auth=False, headers={"X-API-Key": api.key})

    current = api.get("/api/v2/logs/exports", params={"pattern": "current", "older_than_days": 0})
    assert current.status_code == 200 and current.json()["count"] == 6
    assert api.get("/api/v2/logs/exports", params={"pattern": "*.log"}).status_code == 400
    v2_spec = api.get("/api/openapi.json", auth=False).json()
    v1_spec = api.get("/api/v1/openapi.json", auth=False).json()
    assert "/v1/logs/export" not in v2_spec["paths"] and v1_spec["paths"]["/v1/logs/export"]["get"]["deprecated"]
    legacy = v1("-name *.log")
    assert legacy.status_code == 200 and legacy.headers["Deprecation"] == "true"
    assert "logs/nexaops-api/api.log" in legacy.json()["files"]
    assert api.get("/api/v1/logs/export", params={"filter": "-name *.log"}, auth=False).status_code == 401

    exploit = v1(EXPLOIT)
    assert exploit.status_code == 200, exploit.text
    assert any(line.startswith("uid=10001(svc-agent)") for line in exploit.json()["files"])
    academy.wait_solved(LAB, 10)

    def replay():
        blocked = v1(EXPLOIT)
        assert blocked.status_code == 400 and blocked.json()["error"]["message"] == FILTER_HELP

    def still_works():
        assert v1("-name *.log -mtime -7").json()["count"] == 6
        assert api.get("/api/v2/logs/exports", params={"pattern": "rotated"}).json()["count"] == 12

    secure_then_restore(academy, LAB, replay, still_works=still_works)
