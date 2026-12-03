"""Lab 22 rest-batch-dns-blind, end to end through the NexaOps port (the gateway) with the API key from My account:
a name the lookup route refuses reaches the resolver's shell through /api/v2/batch, seen only as a delay."""
from __future__ import annotations

import time

from conftest import secure_then_restore

LAB = "rest-batch-dns-blind"
PAYLOAD = "db-01.nexaops.internal;sleep 5"


def batch(api, *names):
    calls = [{"method": "POST", "path": "/v2/dns/lookups", "body": {"name": name}} for name in names]
    started = time.monotonic()
    response = api.post("/api/v2/batch", json={"requests": calls})
    elapsed = time.monotonic() - started
    assert response.status_code == 200, response.text
    return response.json()["responses"], elapsed


def test_lab22_rest_batch_dns_blind(api, academy):
    academy.fresh(LAB)

    ok = api.post("/api/v2/dns/lookups", json={"name": "db-01.nexaops.internal", "type": "A"})
    assert ok.status_code == 202 and set(ok.json()) == {"id", "status"} and ok.json()["status"] == "accepted"
    assert api.post("/api/v2/dns/lookups", json={"name": "x"}, auth=False).status_code == 401
    refused = api.post("/api/v2/dns/lookups", json={"name": PAYLOAD})
    assert refused.status_code == 422 and refused.json()["error"]["code"] == "validation_failed"
    responses, elapsed = batch(api, "db-01.nexaops.internal")
    assert responses[0]["status"] == 202 and elapsed < 3

    responses, elapsed = batch(api, PAYLOAD)
    assert responses[0] == {"status": 202, "body": {"id": responses[0]["body"]["id"], "status": "accepted"}}
    assert elapsed >= 4.5, f"no observable delay ({elapsed:.1f}s)"
    academy.wait_solved(LAB, 10)

    def replay():
        responses, took = batch(api, PAYLOAD)
        assert responses[0]["status"] == 400 and "host name" in responses[0]["body"]["error"]["message"]
        assert took < 4, "secure implementation still delayed"

    def still_works():
        responses, _ = batch(api, "db-02.nexaops.internal")
        assert responses[0]["status"] == 202

    secure_then_restore(academy, LAB, replay, still_works=still_works)
