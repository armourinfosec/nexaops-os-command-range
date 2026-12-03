"""Lab 39 rest-tls-probe-unicode-rules, end to end through the NexaOps port (the gateway) with the operator's key.

Checks the edge rule set and the NFKC normalisation directly, runs the lab's solution script (labs/<id>/solve.py)
as a learner would, waits for the solve, then runs the script again against the secure build (it must fail) and
leaves the lab reset in vulnerable mode.
"""
from __future__ import annotations

from conftest import run_solution, secure_then_restore

LAB = "rest-tls-probe-unicode-rules"
URL = "/api/v2/network/tls-probe"


def probe(api, host, port=8480):
    return api.post(URL, json={"host": host, "port": port})


def test_lab39_tls_probe_unicode_rules(api, academy):
    academy.fresh(LAB)
    state = academy.status(LAB)
    assert state["deployed"] is True and state["agent_online"] is True

    ok = probe(api, "gateway")
    assert ok.status_code == 200 and ok.json()["reachable"] is True, ok.text
    for host, rule in (("gateway;whoami;", "NX-932110"), ("gate way", "NX-932105"), ("who'ami", "NX-932160"),
                       ("ｇａｔｅｗａｙ；whoami；", "NX-932160"), ("g" * 41, "NX-920300")):
        blocked = probe(api, host)
        assert blocked.status_code == 403 and blocked.json()["error"]["details"][0].startswith(f"rule {rule}"), host
    wide = probe(api, "ｇａｔｅｗａｙ")
    assert wide.status_code == 200 and wide.json()["host"] == "gateway"
    assert not academy.status(LAB)["agent_solved"]

    proc = run_solution(LAB)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "whoami ran on tls-api-01 as svc-agent" in proc.stdout
    academy.wait_solved(LAB, 30)

    def replay():
        again = run_solution(LAB)
        assert again.returncode != 0, again.stdout
        assert "host must be a host name or IP address." in again.stderr

    def still_works():
        assert probe(api, "ｇａｔｅｗａｙ").json()["reachable"] is True

    secure_then_restore(academy, LAB, replay, still_works=still_works)
