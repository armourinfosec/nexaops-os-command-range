"""Lab 27 - soap-maintenance-note-charref (maintenance windows, second-order, dash)."""
import pytest

from conftest import audit_commands, debian_only, rejected, run

pytestmark = debian_only
PAYLOAD = 'Kernel patching";whoami;"'
WINDOW = {"hostName": "web-01.nexaops.internal", "start": "2026-12-12T22:00:00Z", "minutes": "60"}


@pytest.fixture
def agent(make_agent):
    return make_agent("soap_maintenance_windows")


def test_seeded_windows(agent):
    windows = run(agent, "maintenance.list", {})["windows"]
    assert [w["id"] for w in windows] == [1001, 1002, 1003]
    assert windows[0]["host"] == "db-01.nexaops.internal" and windows[0]["status"] == "scheduled"


@pytest.mark.parametrize("mode", ["vulnerable", "secure"])
def test_schedule_then_run(agent, mode):
    agent.set_mode(mode)
    window = run(agent, "maintenance.schedule", {**WINDOW, "note": "Kernel patching (CHG-4502), drain first"})
    assert window["id"] == 1004 and window["status"] == "scheduled" and window["booked_by"] == "marcus.chen"
    opened = run(agent, "maintenance.run", {"windowId": window["id"]})
    assert opened["status"] == "open" and opened["alerts_muted"] is True
    assert opened["notification"] == [
        "Maintenance web-01.nexaops.internal 2026-12-12T22:00:00Z (60 min): Kernel patching (CHG-4502), drain first"]
    assert run(agent, "maintenance.list", {})["windows"][-1]["status"] == "open"
    outbox = (agent.workspace / "outbox" / "notifications.log").read_text()
    assert "pager Maintenance web-01.nexaops.internal" in outbox
    assert audit_commands(agent) == [] and agent.status()["solved"] is False


def test_stored_note_executes_only_when_the_window_opens(agent):
    window = run(agent, "maintenance.schedule", {**WINDOW, "note": PAYLOAD})
    assert window["note"] == PAYLOAD
    assert audit_commands(agent) == [] and agent.status()["solved"] is False
    opened = run(agent, "maintenance.run", {"windowId": window["id"]})
    assert "svc-agent" in opened["notification"]
    status = agent.status()
    assert status["solved"] is True and "maintenance window" in status["evidence"][0]["summary"]


@pytest.mark.parametrize("note", ["x$(whoami)", "x`whoami`", 'x"|whoami #', 'x"&&whoami&&"', "x\";whoami;#"])
def test_other_forms(agent, note):
    window = run(agent, "maintenance.schedule", {**WINDOW, "note": note})
    run(agent, "maintenance.run", {"windowId": window["id"]})
    assert "whoami" in audit_commands(agent) and agent.status()["solved"] is True


def test_secure_blocks_the_payload(agent):
    agent.set_mode("secure")
    for note in (PAYLOAD, "x$(whoami)", "x`whoami`", "a & b", "it's"):
        assert rejected(agent, "maintenance.schedule", {**WINDOW, "note": note}).startswith("note may only contain")
    assert [w["id"] for w in run(agent, "maintenance.list", {})["windows"]] == [1001, 1002, 1003]
    assert "whoami" not in audit_commands(agent) and agent.status()["solved"] is False


def test_secure_rechecks_a_note_stored_earlier(agent):
    window = run(agent, "maintenance.schedule", {**WINDOW, "note": PAYLOAD})   # stored while vulnerable
    agent.set_mode("secure")
    assert rejected(agent, "maintenance.run", {"windowId": window["id"]}).startswith("note may only contain")
    assert "whoami" not in audit_commands(agent) and agent.status()["solved"] is False


def test_validation(agent):
    assert rejected(agent, "maintenance.schedule", {**WINDOW, "hostName": "x;whoami"}) == \
        "hostName must be a host name or IP address."
    assert rejected(agent, "maintenance.schedule", {**WINDOW, "start": "tomorrow"}) == \
        "start must be a UTC time such as 2026-12-05T22:00:00Z."
    assert rejected(agent, "maintenance.schedule", {**WINDOW, "minutes": "5"}) == "minutes must be between 15 and 480."
    assert rejected(agent, "maintenance.schedule", {**WINDOW, "note": "x" * 201}) == \
        "note may be at most 200 characters."
    assert rejected(agent, "maintenance.run", {"windowId": "77"}) == "Unknown maintenance window."
    assert rejected(agent, "maintenance.run", {"windowId": "abc"}) == "Unknown maintenance window."
