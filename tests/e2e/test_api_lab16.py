"""Lab 16 rest-upload-path-filename, end to end through the NexaOps port (the gateway) with the operator's API key.

Resets the lab in vulnerable mode, uploads a file with PUT and a raw body, sends the walkthrough's percent-encoded
file name and waits for the worker to report the lab solved, then replays it against the secure build and leaves
the lab reset in vulnerable mode.
"""
from __future__ import annotations

import hashlib

from conftest import secure_then_restore

LAB = "rest-upload-path-filename"
DATA = b"interval=60\nupstream=collector.nexaops.internal:8443\n"
RAW = {"Content-Type": "application/octet-stream"}


def test_lab16_rest_upload_path_filename(api, academy):
    academy.fresh(LAB)

    def put(segment, data=DATA, headers=RAW, **kw):
        return api.request("PUT", f"/api/v2/files/{segment}", data=data, headers=dict(headers), **kw)

    ok = put("agent-fra1.conf")
    assert ok.status_code == 201, ok.text
    assert ok.json()["sha256"] == hashlib.sha256(DATA).hexdigest() and ok.json()["size"] == len(DATA)
    assert "agent-fra1.conf" in [f["name"] for f in api.get("/api/v2/files").json()["files"]]
    assert put("agent-fra1.conf", headers={"Content-Type": "application/json"}).status_code == 415
    assert put("agent-fra1.conf", auth=False).status_code == 401
    assert "/v2/files/{name}" in api.get("/api/openapi.json", auth=False).json()["paths"]

    exploit = put("x%22%3Bid%3B%22", data=b"x")
    assert exploit.status_code == 201, exploit.text
    assert any("uid=10001(svc-agent)" in line for line in exploit.json()["checks"])
    academy.wait_solved(LAB, 10)

    def replay():
        blocked = put("x%22%3Bid%3B%22", data=b"x")
        assert blocked.status_code == 400 and "file name may only contain" in blocked.json()["error"]["message"]

    def still_works():
        again = put("agent-fra1.conf")
        assert again.status_code == 201 and again.json()["sha256"] == hashlib.sha256(DATA).hexdigest()

    secure_then_restore(academy, LAB, replay, still_works=still_works)
