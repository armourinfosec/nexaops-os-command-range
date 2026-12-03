"""Lab 35 - graphql-maintenance-input-object (queued maintenance requests, second-order, bash)."""
import pytest

from conftest import audit_commands, debian_only, rejected, run

pytestmark = debian_only
PAYLOAD = 'Kernel patching"; whoami #'
REQUEST = {"hostName": "web-01.nexaops.internal", "start": "2026-12-12T22:00:00Z", "minutes": 60,
           "channel": "pager"}


@pytest.fixture
def agent(make_agent):
    return make_agent("gql_maintenance_queue")


def test_seeded_queue(agent):
    requests = run(agent, "maintenance.list", {})["requests"]
    assert [(r["id"], r["status"]) for r in requests] == [(500, "sent"), (501, "queued"), (502, "queued")]


@pytest.mark.parametrize("mode", ["vulnerable", "secure"])
def test_schedule_then_run_the_queue(agent, mode):
    agent.set_mode(mode)
    queued = run(agent, "maintenance.schedule", {**REQUEST, "message": "Kernel patching (CHG-4502), drain first"})
    assert queued["id"] == 503 and queued["status"] == "queued" and queued["requested_by"] == "marcus.chen"
    result = run(agent, "maintenance.run", {})
    assert result["processed"] == 3 and [d["status"] for d in result["deliveries"]] == ["sent"] * 3
    assert result["deliveries"][2]["notification"] == [
        "[pager] Maintenance web-01.nexaops.internal 2026-12-12T22:00:00Z (60 min): Kernel patching (CHG-4502), "
        "drain first"]
    assert "[pager] Maintenance db-01.nexaops.internal" in (agent.workspace / "outbox" / "pager.log").read_text()
    assert "RabbitMQ certificate rotation" in (agent.workspace / "outbox" / "email.log").read_text()
    assert all(r["status"] == "sent" for r in run(agent, "maintenance.list", {})["requests"])
    assert run(agent, "maintenance.run", {})["processed"] == 0
    assert audit_commands(agent) == [] and agent.status()["solved"] is False


def test_queued_message_executes_only_when_the_queue_runs(agent):
    queued = run(agent, "maintenance.schedule", {**REQUEST, "message": PAYLOAD})
    assert queued["message"] == PAYLOAD
    assert audit_commands(agent) == [] and agent.status()["solved"] is False
    result = run(agent, "maintenance.run", {})
    assert "svc-agent" in result["deliveries"][-1]["notification"]
    status = agent.status()
    assert status["solved"] is True and "queued maintenance requests" in status["evidence"][0]["summary"]


@pytest.mark.parametrize("message", ["x$(whoami)", "x`whoami`", 'x" | whoami #', 'x" && whoami && "', 'x"; whoami; "',
                                     "x\"; { whoami; }; #"])
def test_other_forms(agent, message):
    run(agent, "maintenance.schedule", {**REQUEST, "message": message})
    run(agent, "maintenance.run", {})
    assert "whoami" in audit_commands(agent) and agent.status()["solved"] is True


def test_secure_blocks_the_payload(agent):
    agent.set_mode("secure")
    for message in (PAYLOAD, "x$(whoami)", "x`whoami`", "a & b", "it's"):
        assert rejected(agent, "maintenance.schedule", {**REQUEST, "message": message}).startswith(
            "input.notify.message may only contain")
    assert [r["id"] for r in run(agent, "maintenance.list", {})["requests"]] == [500, 501, 502]
    assert "whoami" not in audit_commands(agent) and agent.status()["solved"] is False


def test_secure_rechecks_a_message_queued_earlier(agent):
    queued = run(agent, "maintenance.schedule", {**REQUEST, "message": PAYLOAD})   # queued while vulnerable
    agent.set_mode("secure")
    result = run(agent, "maintenance.run", {})
    held = result["deliveries"][-1]
    assert held["id"] == queued["id"] and held["status"] == "held" and held["notification"] == []
    assert held["reason"].startswith("input.notify.message may only contain")
    assert [d["status"] for d in result["deliveries"][:2]] == ["sent", "sent"]
    assert "whoami" not in audit_commands(agent) and agent.status()["solved"] is False


def test_validation(agent):
    assert rejected(agent, "maintenance.schedule", {**REQUEST, "hostName": "x;whoami", "message": "m"}) == \
        "input.hostName must be a host name or IP address."
    assert rejected(agent, "maintenance.schedule", {**REQUEST, "start": "tomorrow", "message": "m"}) == \
        "input.window.start must be a UTC time such as 2026-12-05T22:00:00Z."
    assert rejected(agent, "maintenance.schedule", {**REQUEST, "minutes": 5, "message": "m"}) == \
        "input.window.minutes must be between 15 and 480."
    assert rejected(agent, "maintenance.schedule", {**REQUEST, "channel": "sms", "message": "m"}) == \
        "input.notify.channel must be pager, email or chat."
    assert rejected(agent, "maintenance.schedule", {**REQUEST, "message": "  "}) == \
        "input.notify.message is required."
    assert rejected(agent, "maintenance.schedule", {**REQUEST, "message": "x" * 201}) == \
        "input.notify.message may be at most 200 characters."
