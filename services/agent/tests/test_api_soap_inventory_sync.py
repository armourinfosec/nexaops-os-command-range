"""Lab 53 - soap-inventory-sync-grep-chain (InventorySync SOAP + ops console tickets, Debian, `grep` argv)."""
import pytest

from conftest import debian_only, rejected, run

pytestmark = debian_only
HEX = "0123456789abcdef"
TICKET_MESSAGE = "A valid sync ticket is required; the ops console issues sync tickets per host."


@pytest.fixture
def agent(make_agent):
    return make_agent("soap_inventory_sync")


def ticket(agent, host="db-01"):
    return run(agent, "sync.ticket", {"host": host})["ticket"]


def sync(agent, filters, tk=None, host="db-01"):
    return run(agent, "sync.run", {"ticket": tk or ticket(agent, host), "filters": filters})


def probe(found: str, chars: str) -> list[str]:
    rest = 12 - len(found) - 1
    return [f"^{found}[{chars}]" + "[0-9a-f]" * rest + "$", "conf/sync-signing.key"]


@pytest.mark.parametrize("mode", ["vulnerable", "secure"])
def test_inventory_is_matched(agent, mode):
    agent.set_mode(mode)
    tk = ticket(agent)
    assert tk.startswith("IST-") and len(tk) == 20
    assert sync(agent, ["postgresql"], tk) == {"host": "db-01", "inSync": True}
    assert sync(agent, ["redis-server"], tk) == {"host": "db-01", "inSync": False}
    assert sync(agent, ["redis-server"], host="cache-01") == {"host": "cache-01", "inSync": True}
    assert "keeps no inventory" in rejected(agent, "sync.ticket", {"host": "win-ad-01"})
    assert agent.status()["solved"] is False


@pytest.mark.parametrize("mode", ["vulnerable", "secure"])
def test_a_sync_needs_a_ticket(agent, mode):
    agent.set_mode(mode)
    for tk in ("", "IST-0000000000000000"):
        assert rejected(agent, "sync.run", {"ticket": tk, "filters": ["nginx"]}) == TICKET_MESSAGE
        assert rejected(agent, "sync.confirm", {"ticket": tk, "signature": "0" * 12}) == TICKET_MESSAGE
    tk = ticket(agent)
    assert rejected(agent, "sync.run", {"ticket": tk, "filters": []}) == "Send at least one filter."
    assert rejected(agent, "sync.run", {"ticket": tk, "filters": ["a"] * 9}).startswith("At most 8 filters")


def test_the_filter_check_refuses_paths_outside(agent):
    tk = ticket(agent)
    for value in ("/etc/passwd", "../conf/sync-signing.key"):
        assert rejected(agent, "sync.run", {"ticket": tk, "filters": ["x", value]}) == \
            "Filters may not contain '..' or start with '/'."


def test_a_second_filter_is_one_more_file_to_search(agent):
    key = agent.state["secrets"]["sync_key"]
    tk = ticket(agent)
    assert sync(agent, probe("", key[0]), tk)["inSync"] is True
    assert sync(agent, probe("", "".join(c for c in HEX if c != key[0])), tk)["inSync"] is False
    assert sync(agent, ["-e", "^" + key + "$", "conf/sync-signing.key"], tk)["inSync"] is True
    # A second plain filter is a missing file: grep's error makes the answer false even though the first matches.
    assert sync(agent, ["postgresql", "nginx"], tk)["inSync"] is False


def test_the_key_is_read_one_answer_at_a_time_and_confirmed(agent):
    tk = ticket(agent)
    found = ""
    for _ in range(12):
        candidates = HEX
        while len(candidates) > 1:
            half = candidates[: len(candidates) // 2]
            candidates = half if sync(agent, probe(found, half), tk)["inSync"] else candidates[len(half):]
        found += candidates
    assert found == agent.state["secrets"]["sync_key"]
    assert agent.status()["solved"] is False                  # reading it is not enough
    assert run(agent, "sync.confirm", {"ticket": tk, "signature": found}) == \
        {"host": "db-01", "confirmed": True, "keyFile": "conf/sync-signing.key"}
    status = agent.status()
    assert status["solved"] is True and "sync signing key" in status["evidence"][0]["summary"]


def test_a_wrong_signature_does_not_solve(agent):
    tk = ticket(agent)
    assert run(agent, "sync.confirm", {"ticket": tk, "signature": "0" * 12})["confirmed"] is False
    assert run(agent, "sync.confirm", {"ticket": tk, "signature": ""})["confirmed"] is False
    assert agent.status()["solved"] is False


def test_secure_build_refuses_the_extra_file_and_options(agent):
    agent.set_mode("secure")
    key = agent.state["secrets"]["sync_key"]
    tk = ticket(agent)
    for filters in (probe("", key[0]), ["nginx", "conf/sync-signing.key"], ["^" + key + "$"]):
        assert rejected(agent, "sync.run", {"ticket": tk, "filters": filters}) == \
            "Filters may only contain letters, digits, dots, dashes and underscores (at most 64 characters)."
    # A filter that looks like an option or a file name is only a pattern now.
    assert sync(agent, ["-r", "sync-signing.key", key], tk)["inSync"] is False
    assert sync(agent, ["nginx", "postgresql"], tk)["inSync"] is True
    assert run(agent, "sync.confirm", {"ticket": tk, "signature": key})["confirmed"] is True
    assert agent.status()["solved"] is False                  # only the vulnerable build's checks count


def test_reset_rotates_the_key_and_drops_tickets(agent):
    key = agent.state["secrets"]["sync_key"]
    tk = ticket(agent)
    agent.reset()
    assert agent.state["secrets"]["sync_key"] != key
    assert rejected(agent, "sync.run", {"ticket": tk, "filters": ["nginx"]}) == TICKET_MESSAGE
    assert (agent.workspace / "conf" / "sync-signing.key").read_text().strip() == agent.state["secrets"]["sync_key"]
