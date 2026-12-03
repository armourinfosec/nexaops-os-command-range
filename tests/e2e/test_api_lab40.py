"""Lab 40 rest-metrics-v1-timing-token, end to end through the NexaOps port (the gateway) with the operator's key.

Checks that v2 refuses a shell label and that the retired v1 text push answers 202 whatever happens, runs the lab's
solution script (timing extraction of the relay token, then verification), waits for the solve, then runs the
script again against the secure build (it must stop at its calibration step) and leaves the lab reset in
vulnerable mode.
"""
from __future__ import annotations

import re
import time

from conftest import run_solution, secure_then_restore

LAB = "rest-metrics-v1-timing-token"


def v1_push(api, label):
    started = time.monotonic()
    response = api.post("/api/v1/metrics", data=f'nxo_e2e_probe{{site="{label}"}} 1\n'.encode(),
                        headers={"Content-Type": "text/plain"})
    return response, time.monotonic() - started


def test_lab40_metrics_v1_timing_token(api, academy):
    academy.fresh(LAB)
    state = academy.status(LAB)
    assert state["deployed"] is True and state["agent_online"] is True

    v2 = api.post("/api/v2/metrics", json={"samples": [{"name": "nxo_e2e", "labels": {"site": "$(id)"}, "value": 1}]})
    assert v2.status_code == 422
    plain, quick = v1_push(api, "fra1")
    assert plain.status_code == 202 and plain.json() == {"accepted": 1}
    slept, slow = v1_push(api, "$(sleep 2)")
    assert slept.status_code == 202 and slept.json() == {"accepted": 1} and slow >= quick + 1.5
    assert api.get("/api/v2/metrics/relay").json()["token"]["source"] == "conf/relay.token"
    wrong = api.post("/api/v2/metrics/relay-token/verify", json={"token": "00000000"})
    assert wrong.status_code == 200 and wrong.json()["valid"] is False      # 1 in 2**32 to be right
    assert not academy.status(LAB)["agent_solved"]

    proc = run_solution(LAB)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert re.search(r"relay token: [0-9a-f]{8}$", proc.stdout.strip()), proc.stdout
    academy.wait_solved(LAB, 30)

    def replay():
        again = run_solution(LAB)
        assert again.returncode != 0, again.stdout
        assert "no time signal" in again.stderr

    def still_works():
        response, _ = v1_push(api, "fra1")
        assert response.status_code == 202 and response.json() == {"accepted": 1}

    secure_then_restore(academy, LAB, replay, still_works=still_works)
