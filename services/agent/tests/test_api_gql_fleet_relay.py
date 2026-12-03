"""Lab 61 - graphql-fleet-relay-quoting-chain (fleet relay queue, Debian): a label quoted by bash's printf %q is
run by the relay's /bin/sh, which is dash; $'…' quoting means nothing to dash."""
import json

import pytest

from conftest import debian_only, rejected, run

pytestmark = debian_only
PAYLOAD = r"\001\047\073cat conf/relay-signing.key\073#"


@pytest.fixture
def agent(make_agent):
    return make_agent("gql_fleet_relay")


def relay_id(agent, index=0) -> str:
    return run(agent, "relay.list", {})["relays"][index]["relayId"]


def key(agent) -> str:
    return agent.state["secrets"]["relay_key"]


@pytest.mark.parametrize("mode", ["vulnerable", "secure"])
def test_list_queue_and_flush(agent, mode):
    agent.set_mode(mode)
    listed = run(agent, "relay.list", {})
    assert [r["site"] for r in listed["relays"]] == ["AMS1", "WAW1"] and "/graphql/fleet" in listed["tasks"]
    rid = listed["relays"][0]["relayId"]
    assert rid.startswith("rly-ams1-") and listed["relays"][0]["pending"] == []
    task = run(agent, "relay.queue", {"relayId": rid.upper(), "label": "weekly sync (fra1)"})
    assert task["taskId"] == "RT-1" and task["queued"] is True and task["queuedBy"] == "marcus.chen"
    assert task["command"] == rf"nxo-relay --relay {rid} --label weekly\ sync\ \(fra1\)"
    pending = run(agent, "relay.list", {})["relays"][0]["pending"]
    assert [p["taskId"] for p in pending] == ["RT-1"] and "decoded" not in pending[0]
    flushed = run(agent, "relay.flush", {"relayId": rid})
    assert flushed["ran"] == 1 and len(flushed["output"]) == 1
    assert flushed["output"][0].startswith(f'nxo-relay: {rid} forwarded "weekly sync (fra1)" to fra1-core-relay')
    after = run(agent, "relay.list", {})["relays"][0]
    assert after["pending"] == [] and after["lastFlush"]["ran"] == 1
    assert key(agent) not in json.dumps(flushed) and agent.status()["solved"] is False


def test_validation(agent):
    rid = relay_id(agent)
    assert rejected(agent, "relay.queue", {"relayId": "rly-ams1-000000", "label": "x"}).startswith("Unknown relay.")
    assert rejected(agent, "relay.flush", {"relayId": "ams1"}).startswith("Unknown relay.")
    for label in ("a;id", "a|id", "a&id", "$(id)", "`id`", "a\nb", "a\x01b", "", " ", "x" * 121):
        assert rejected(agent, "relay.queue", {"relayId": rid, "label": label}) == \
            "label may not contain ; | & $ or backticks (120 characters at most).", repr(label)
    for number in range(20):
        run(agent, "relay.queue", {"relayId": rid, "label": f"task {number}"})
    assert rejected(agent, "relay.queue", {"relayId": rid, "label": "one more"}).startswith("The relay queue is full")


def test_escapes_are_decoded_and_quoted_by_bash(agent):
    rid = relay_id(agent)
    tab = run(agent, "relay.queue", {"relayId": rid, "label": r"nightly\tbackup"})
    assert tab["command"].endswith(r"--label $'nightly\tbackup'")          # ANSI-C quoting, a bash feature
    quote = run(agent, "relay.queue", {"relayId": rid, "label": r"ops\047 run"})
    assert quote["command"].endswith(r"--label ops\'\ run")                 # no control character: backslashes
    output = run(agent, "relay.flush", {"relayId": rid})["output"]
    # dash reads $'nightly\tbackup' as $ + 'nightly\tbackup': the label arrives with a $ and no tab.
    assert '"$nightly\\tbackup"' in output[0] and "\"ops' run\"" in output[1]


def test_a_control_character_and_a_quote_break_out_on_the_relay(agent):
    rid = relay_id(agent, 1)
    task = run(agent, "relay.queue", {"relayId": rid, "label": PAYLOAD})
    assert task["command"].endswith(r"--label $'\001\';cat conf/relay-signing.key;#'")
    assert agent.status()["solved"] is False                                # queued, nothing ran yet
    flushed = run(agent, "relay.flush", {"relayId": rid})
    assert key(agent) in flushed["output"]
    status = agent.status()
    assert status["solved"] is True and "relay signing key" in status["evidence"][0]["summary"]


def test_secure_flush_passes_the_decoded_label_as_one_argument(agent):
    agent.set_mode("secure")
    rid = relay_id(agent)
    run(agent, "relay.queue", {"relayId": rid, "label": PAYLOAD})
    run(agent, "relay.queue", {"relayId": rid, "label": r"nightly\tbackup"})
    flushed = run(agent, "relay.flush", {"relayId": rid})
    assert flushed["ran"] == 2 and len(flushed["output"]) == 2
    assert "\x01';cat conf/relay-signing.key;#" in flushed["output"][0] and '"nightly\tbackup"' in flushed["output"][1]
    assert key(agent) not in json.dumps(flushed) and agent.status()["solved"] is False


def test_reset_rotates_the_key_and_the_relay_ids(agent):
    old_key, old_id = key(agent), relay_id(agent)
    run(agent, "relay.queue", {"relayId": old_id, "label": "x"})
    agent.reset()
    assert key(agent) != old_key and relay_id(agent) != old_id
    assert run(agent, "relay.list", {})["relays"][0]["pending"] == []
