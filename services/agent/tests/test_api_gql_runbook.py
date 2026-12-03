"""Lab 38 - graphql-runbook-batch-second-order (runbook renderer, dash)."""
import pytest

from conftest import audit_commands, debian_only, rejected, run
from nexaops_agent.labs import gql_runbook_notes as lab

pytestmark = debian_only
PAYLOAD = 'x"; whoami; "'


@pytest.fixture
def agent(make_agent):
    return make_agent("gql_runbook_notes")


def test_seeded_runbooks(agent):
    items = run(agent, "runbook.list", {})["items"]
    assert [r["id"] for r in items] == ["RB-101", "RB-102", "RB-103"]
    assert items[0]["notes"][0]["author"] == "a.novak" and items[2]["notes"] == []


@pytest.mark.parametrize("mode", ["vulnerable", "secure"])
def test_add_then_render(agent, mode):
    agent.set_mode(mode)
    runbook = run(agent, "runbook.note.add", {"runbook_id": "rb-103", "note": "Drain via the load balancer (pool web)"})
    assert runbook["id"] == "RB-103" and runbook["notes"][-1]["author"] == "marcus.chen"
    rendered = run(agent, "runbook.render", {"id": "RB-103"})
    assert rendered["lines"][0] == "Runbook RB-103: Drain web-02 for kernel patching"
    assert rendered["lines"][1] == "Service: Customer portal (owner web-team)"
    assert rendered["lines"][2].startswith("  - Drain via the load balancer (pool web) (marcus.chen, 2026-")
    assert rendered["exit_code"] == 0 and audit_commands(agent) == [] and agent.status()["solved"] is False


def test_unknown_runbook(agent):
    assert rejected(agent, "runbook.render", {"id": "RB-999"}) == "Unknown runbook."
    assert rejected(agent, "runbook.note.add", {"runbook_id": "x;id", "note": "n"}) == "Unknown runbook."


def test_stored_note_executes_only_when_rendered(agent):
    stored = run(agent, "runbook.note.add", {"runbook_id": "RB-102", "note": PAYLOAD})
    assert stored["notes"][-1]["text"] == PAYLOAD
    assert audit_commands(agent) == [] and agent.status()["solved"] is False
    rendered = run(agent, "runbook.render", {"id": "RB-102"})
    assert "svc-agent" in rendered["lines"]
    status = agent.status()
    assert status["solved"] is True and "stored note was rendered" in status["evidence"][0]["summary"]


@pytest.mark.parametrize("payload", ["$(whoami)", "`whoami`", 'x" | whoami #', 'x"\nwhoami\n"'])
def test_other_payloads(agent, payload):
    run(agent, "runbook.note.add", {"runbook_id": "RB-101", "note": payload})
    run(agent, "runbook.render", {"id": "RB-101"})
    assert "whoami" in audit_commands(agent) and agent.status()["solved"] is True


def test_secure_build_blocks_the_note(agent):
    agent.set_mode("secure")
    assert rejected(agent, "runbook.note.add", {"runbook_id": "RB-102", "note": PAYLOAD}) == lab.NOTE_MESSAGE
    rendered = run(agent, "runbook.render", {"id": "RB-102"})
    assert "svc-agent" not in rendered["lines"] and audit_commands(agent) == []
    assert agent.status()["solved"] is False


def test_secure_render_prints_a_note_stored_earlier_as_text(agent):
    run(agent, "runbook.note.add", {"runbook_id": "RB-101", "note": PAYLOAD})   # stored before the switch
    agent.set_mode("secure")
    rendered = run(agent, "runbook.render", {"id": "RB-101"})
    assert any(line.startswith(f"  - {PAYLOAD} (marcus.chen, ") for line in rendered["lines"])
    assert audit_commands(agent) == [] and agent.status()["solved"] is False


def test_reset_restores_the_runbooks(agent):
    run(agent, "runbook.note.add", {"runbook_id": "RB-101", "note": "temporary"})
    agent.reset()
    assert len(run(agent, "runbook.list", {})["items"][0]["notes"]) == 1


def test_module_contract():
    assert lab.LAB_ID == "graphql-runbook-batch-second-order"
    assert set(lab.OPERATIONS) == {"runbook.list", "runbook.note.add", "runbook.render"}
