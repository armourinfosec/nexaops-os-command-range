"""REST API labs (14-22), end to end through the NexaOps port (the gateway), with the API key from My account.

Each test resets the lab in vulnerable mode, checks the API feature works, sends the walkthrough's request and
waits for the worker to report the lab solved, then replays it against the secure build (not solved, feature
still works) and leaves the lab reset in vulnerable mode.
"""
from __future__ import annotations

from conftest import secure_then_restore


# ---------------------------------------------------------------- 14 path parameter
def test_lab14_rest_ping_path_target(api, academy):
    lab = "rest-ping-path-target"
    academy.fresh(lab)

    def ping(segment):
        return api.get(f"/api/v2/diagnostics/ping/{segment}?count=1")

    ok = ping("app-01.nexaops.internal")
    assert ok.status_code == 200 and ok.json()["reachable"] is True
    assert api.get("/api/v2/diagnostics/ping/x", auth=False).status_code == 401
    spec = api.get("/api/openapi.json", auth=False).json()
    assert "/v2/diagnostics/ping/{target}" in spec["paths"]
    exploit = ping("127.0.0.1%3Bwhoami")
    assert exploit.status_code == 200 and "svc-agent" in exploit.json()["output"]
    academy.wait_solved(lab, 10)

    def replay():
        blocked = ping("127.0.0.1%3Bwhoami")
        assert blocked.status_code == 400 and "host name" in blocked.json()["error"]["message"]

    def still_works():
        assert ping("db-01.nexaops.internal").json()["reachable"] is True

    secure_then_restore(academy, lab, replay, still_works=still_works)
