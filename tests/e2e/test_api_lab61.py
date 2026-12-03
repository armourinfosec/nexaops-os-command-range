"""Lab 61 graphql-fleet-relay-quoting-chain, end to end through the NexaOps port (the gateway).

Checks the way in (the fleet gateway refuses introspection, but near-miss mutation names get "Did you mean …?";
lab 37's Query suggestion is unchanged), the label rule, and the quirk (a tab makes bash's printf %q write $'…',
which the relay's dash forwards literally). Runs the walkthrough's solution script — a relay id from the Automation
API, a label whose decoded control character and quote break out of the quoting when the queue is flushed — and
waits for the solve. Then runs the script against the secure build, where it must fail without solving, checks
that queueing and flushing still work, and leaves the lab reset in vulnerable mode.
"""
from __future__ import annotations

import re

from conftest import run_solution, secure_then_restore

LAB = "graphql-fleet-relay-quoting-chain"
FLEET = "/graphql/fleet"
QUEUE = "mutation($r: ID!, $l: String!) { queueRelayTask(relayId: $r, label: $l) { taskId command } }"
FLUSH = "mutation($r: ID!) { flushRelayQueue(relayId: $r) { ran output } }"


def test_lab61_graphql_fleet_relay_quoting_chain(api, academy):
    academy.fresh(LAB)
    state = academy.status(LAB)
    assert state["deployed"] is True and state["agent_online"] is True

    listed = api.get("/api/v2/fleet/relay")
    assert listed.status_code == 200 and "/graphql/fleet" in listed.json()["tasks"]
    relay = listed.json()["relays"][0]["relayId"]
    assert re.fullmatch(r"rly-ams1-[0-9a-f]{6}", relay)

    def fleet(query, variables=None):
        return api.graphql(query, variables, path=FLEET).json()

    assert "introspection" in fleet('{ __type(name: "Mutation") { fields { name } } }')["errors"][0]["message"]
    assert "Did you mean 'queueRelayTask'?" in fleet("mutation { queueRelay }")["errors"][0]["message"]
    assert "Did you mean 'flushRelayQueue'?" in fleet("mutation { flushQueue }")["errors"][0]["message"]
    assert "Did you mean 'agentDiagnostics'?" in fleet("{ diagnostics }")["errors"][0]["message"]   # lab 37

    for label in ("weekly;id", "$(id)", "a`id`", "x" * 121):
        refused = fleet(QUEUE, {"r": relay, "l": label})
        assert refused["errors"][0]["message"].startswith("label may not contain"), label
    tab = fleet(QUEUE, {"r": relay, "l": r"probe\tA"})["data"]["queueRelayTask"]
    assert tab["command"].endswith(r"--label $'probe\tA'")
    flushed = fleet(FLUSH, {"r": relay})["data"]["flushRelayQueue"]
    assert flushed["ran"] == 1 and '"$probe\\tA"' in flushed["output"][0]

    proc = run_solution(LAB)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "fleet mutations: queueRelayTask, flushRelayQueue" in proc.stdout
    secret = re.search(r"relay signing key: (rsk-[0-9a-f]{24})", proc.stdout)
    assert secret, proc.stdout
    academy.wait_solved(LAB, 30)

    def replay():
        result = run_solution(LAB)
        assert result.returncode != 0, result.stdout
        assert "the relay's shell reads $'…' quoting" in result.stdout and "rsk-" not in result.stdout

    def still_works():
        relay_id = api.get("/api/v2/fleet/relay").json()["relays"][1]["relayId"]
        fleet(QUEUE, {"r": relay_id, "l": "weekly sync (fra1)"})
        fleet(QUEUE, {"r": relay_id, "l": r"nightly\tbackup"})
        output = fleet(FLUSH, {"r": relay_id})["data"]["flushRelayQueue"]["output"]
        assert 'forwarded "weekly sync (fra1)"' in output[0] and 'forwarded "nightly\tbackup"' in output[1], output

    secure_then_restore(academy, LAB, replay, still_works=still_works)
