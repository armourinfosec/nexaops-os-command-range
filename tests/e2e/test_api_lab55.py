"""Lab 55 - graphql-smtp-probe-alias-oracle, end to end through the NexaOps port (the gateway) with the operator's key.

Checks the limits in front of probeSmtp (16 probes an operation, 5 operations a batch, 5 requests a minute per
key) and the one-bit oracle, runs the lab's solution script (two batched requests of aliases, then the credential
check), waits for the solve, then runs the script again against the secure build (it must stop at its calibration
step) and leaves the lab reset in vulnerable mode. The per-key rate limit is checked last.
"""
from __future__ import annotations

import re
import time

from conftest import run_solution, secure_then_restore

LAB = "graphql-smtp-probe-alias-oracle"
RELAY = "smtp-relay-01.nexaops.internal"
RATE_MESSAGE = "Rate limit exceeded: SMTP probes are limited to 5 requests a minute per API key. Retry in"


def aliases(n: int) -> str:
    return "{ " + " ".join(f'p{i}: probeSmtp(host: "{RELAY}") {{ open }}' for i in range(n)) + " }"


def limited(api, body):
    """A request with probes, waiting out the per-key rate limit the way a script does."""
    for _attempt in range(3):
        response = api.post("/graphql", json=body)
        wait = re.search(r"Retry in (\d+) s", response.text) if response.status_code == 400 else None
        if not wait:
            return response
        time.sleep(int(wait.group(1)) + 1)
    raise AssertionError("the probe rate limit never cleared")


def test_lab55_graphql_smtp_probe_alias_oracle(api, academy):
    academy.fresh(LAB)
    state = academy.status(LAB)
    assert state["deployed"] is True and state["agent_online"] is True

    relay = api.graphql("{ mailRelay { gateway credentialSource credentialFormat } }").json()["data"]["mailRelay"]
    assert relay == {"gateway": "smtp-gql-01", "credentialSource": "conf/smtp-relay.pass",
                     "credentialFormat": "8 lowercase hexadecimal characters"}

    # The caps refuse a request before anything runs.
    before = academy.status(LAB)["operations"]
    too_many = api.post("/graphql", json={"query": aliases(17)})
    assert too_many.status_code == 400
    assert too_many.json()["errors"][0]["message"] == "An operation may contain at most 16 SMTP probes."
    six = api.post("/graphql", json=[{"query": aliases(1)}] + [{"query": "{ me { username } }"}] * 5)
    assert six.status_code == 400
    assert six.json()["errors"][0]["message"] == "A batch that contains SMTP probes may hold at most 5 operations."
    assert academy.status(LAB)["operations"] == before

    # One bit: no output, no errors, only the exit status of whatever ran last.
    oracle = limited(api, {"query": '{ relay: probeSmtp(host: "%s") { open gateway } '
                                    'yes: probeSmtp(host: "x;true #") { open } '
                                    'no: probeSmtp(host: "x;false #") { open } '
                                    'quiet: probeSmtp(host: "x;id;false #") { open host port checkedAt } }' % RELAY})
    data = oracle.json()["data"]
    assert data["relay"] == {"open": False, "gateway": "smtp-gql-01"}
    assert data["yes"] == {"open": True} and data["no"] == {"open": False}
    assert data["quiet"]["open"] is False and "uid=" not in oracle.text
    wrong = api.graphql('mutation { verifyRelayCredential(secret: "00000000") { valid } }').json()
    assert wrong["data"]["verifyRelayCredential"]["valid"] is False          # 1 in 2**32 to be right
    assert not academy.status(LAB)["agent_solved"]

    proc = run_solution(LAB)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert re.search(r"relay credential: [0-9a-f]{8}$", proc.stdout.strip()), proc.stdout
    assert "calibration: x;true # is open" in proc.stdout
    academy.wait_solved(LAB, 30)

    def replay():
        again = run_solution(LAB)
        assert again.returncode != 0, again.stdout
        assert "calibration refused: host must be a host name or IP address." in again.stderr, again.stderr

    def still_works():
        response = limited(api, {"query": '{ probeSmtp(host: "%s") { host open } }' % RELAY})
        assert response.json() == {"data": {"probeSmtp": {"host": RELAY, "open": False}}}

    secure_then_restore(academy, LAB, replay, still_works=still_works)

    # At most 5 requests with probes in any minute: 6 quick ones meet a refusal (other fields stay unlimited).
    refusal = None
    for _ in range(6):
        response = api.post("/graphql", json={"query": '{ probeSmtp(host: "%s") { open } }' % RELAY})
        if response.status_code == 400:
            refusal = response.json()["errors"][0]["message"]
            break
    assert refusal and refusal.startswith(RATE_MESSAGE), refusal
    assert api.graphql("{ me { username } }").status_code == 200
