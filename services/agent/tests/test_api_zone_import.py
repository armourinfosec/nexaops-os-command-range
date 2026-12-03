"""Lab 45 - rest-zone-import-ticket-chain (Automation API DNS zone import, Alpine, BusyBox ash)."""
import pytest

from conftest import alpine_only, b64, rejected, run

pytestmark = alpine_only
ZONE = "fra1.nexaops.internal"
VALID = (f"$ORIGIN {ZONE}.\n$TTL 3600\n@ IN SOA ns1.nexaops.internal. hostmaster.nexaops.internal. "
         "2026120301 3600 600 604800 300\n@ IN NS ns1.nexaops.internal.\napp-02 IN A 172.30.40.34\n").encode()
HEX = "0123456789abcdef"


def oracle_name(position: int, chars: str) -> str:
    return (f'x.zone";case $(cd conf&&cut -c{position} tsig.key) in [{chars}]) exit 0;; *) exit 1;; esac;#.zone')


@pytest.fixture
def agent(make_agent):
    return make_agent("api_zone_import")


def ticket(agent, zone=ZONE):
    return run(agent, "tickets.issue", {"zone": zone})["ticket"]


def upload(agent, name, data=VALID, zone=ZONE, tk=None):
    return run(agent, "zones.import", {"zone": zone, "ticket": tk or ticket(agent, zone), "fileName": name,
                                       "content_b64": b64(data)})


@pytest.mark.parametrize("mode", ["vulnerable", "secure"])
def test_zone_files_are_checked(agent, mode):
    agent.set_mode(mode)
    tk = ticket(agent)
    good = upload(agent, "fra1-2026-12-03.zone", tk=tk)
    assert good == {"zone": ZONE, "fileName": "fra1-2026-12-03.zone", "ticketValid": True, "valid": True,
                    "records": 3}
    for data in (b"just text\n", VALID.replace(b"$ORIGIN fra1", b"$ORIGIN lon"), VALID + b"x IN HINFO a b\n"):
        assert upload(agent, "broken.zone", data=data, tk=tk)["valid"] is False
    zones = {z["zone"]: z for z in run(agent, "zones.list", {})["zones"]}
    assert set(zones) == {"nexaops.internal", "fra1.nexaops.internal", "lon.nexaops.internal"}
    assert zones[ZONE]["lastImport"] is not None


@pytest.mark.parametrize("mode", ["vulnerable", "secure"])
def test_an_import_needs_a_ticket_for_the_zone(agent, mode):
    agent.set_mode(mode)
    for tk in ("", "ZT-0000000000000000", ticket(agent, "lon.nexaops.internal")):
        assert run(agent, "zones.import", {"zone": ZONE, "ticket": tk, "fileName": "a.zone",
                                           "content_b64": b64(VALID)}) == {"zone": ZONE, "ticketValid": False}
    assert "Unknown zone" in rejected(agent, "tickets.issue", {"zone": "evil.example"})


def test_the_file_name_answers_one_question_at_a_time(agent):
    key = agent.state["secrets"]["tsig_key"]
    tk = ticket(agent)
    first = key[0]
    assert upload(agent, oracle_name(1, first), tk=tk)["valid"] is True
    others = "".join(c for c in HEX if c != first)
    assert upload(agent, oracle_name(1, others), tk=tk)["valid"] is False


def test_the_key_is_read_with_the_oracle_and_verified(agent):
    tk = ticket(agent)
    found = ""
    for position in range(1, 13):
        candidates = HEX
        while len(candidates) > 1:
            half = candidates[: len(candidates) // 2]
            candidates = half if upload(agent, oracle_name(position, half), tk=tk)["valid"] else \
                candidates[len(half):]
        found += candidates
    assert found == agent.state["secrets"]["tsig_key"]
    assert agent.status()["solved"] is False                  # reading it is not enough
    assert run(agent, "tsig.verify", {"zone": ZONE, "key": found}) == {"zone": ZONE, "valid": True}
    status = agent.status()
    assert status["solved"] is True and "TSIG key" in status["evidence"][0]["summary"]


def test_a_wrong_key_does_not_solve(agent):
    assert run(agent, "tsig.verify", {"zone": ZONE, "key": "0" * 12})["valid"] is False
    assert run(agent, "tsig.verify", {"zone": ZONE, "key": "not-a-key"})["valid"] is False
    assert agent.status()["solved"] is False


def test_secure_build_refuses_the_name_and_keeps_the_answer_honest(agent):
    agent.set_mode("secure")
    key = agent.state["secrets"]["tsig_key"]
    tk = ticket(agent)
    for name in (oracle_name(1, key[0]), 'a";id;#.zone', "a$(id).zone", "-x.zone", "a b.zone"):
        assert rejected(agent, "zones.import", {"zone": ZONE, "ticket": tk, "fileName": name,
                                                "content_b64": b64(VALID)}) == \
            "The zone file name may only contain letters, digits, dots, dashes and underscores and end with .zone."
    assert run(agent, "tsig.verify", {"zone": ZONE, "key": key})["valid"] is True
    assert agent.status()["solved"] is False                  # only the vulnerable build's checks count


def test_name_rules_in_both_builds(agent):
    tk = ticket(agent)
    for name in ("a.txt", "dir/a.zone", "x" * 116 + ".zone"):
        assert rejected(agent, "zones.import", {"zone": ZONE, "ticket": tk, "fileName": name,
                                                "content_b64": b64(VALID)}).startswith("The zone file name must")


def test_reset_rotates_the_key_and_drops_tickets(agent):
    key = agent.state["secrets"]["tsig_key"]
    tk = ticket(agent)
    agent.reset()
    assert agent.state["secrets"]["tsig_key"] != key
    assert run(agent, "zones.import", {"zone": ZONE, "ticket": tk, "fileName": "a.zone",
                                       "content_b64": b64(VALID)})["ticketValid"] is False
    assert (agent.workspace / "conf" / "tsig.key").read_text().strip() == agent.state["secrets"]["tsig_key"]
