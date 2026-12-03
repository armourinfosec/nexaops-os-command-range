"""Lab 47 - soap-log-rotation-xml-encoding (LogRotation.RotateLog; the suffix reaches dash, output goes to the archive)."""
import base64

import pytest

from conftest import audit_commands, debian_only, rejected, run

pytestmark = debian_only
PAYLOAD = "1 $(id > archive/id.txt)"


@pytest.fixture
def agent(make_agent):
    return make_agent("soap_log_rotation")


def rotate(agent, suffix, log="agent.log"):
    return run(agent, "logs.rotate", {"logName": log, "suffix": suffix})


def fetch(agent, name):
    result = run(agent, "logs.fetch", {"name": name})
    return base64.b64decode(result["content_b64"]).decode()


def test_module_contract():
    from nexaops_agent.labs import soap_log_rotation
    assert soap_log_rotation.LAB_ID == "soap-log-rotation-xml-encoding"
    assert soap_log_rotation.OPERATIONS == {"logs.list": ("list_logs", "list_logs"),
                                            "logs.rotate": ("vulnerable_rotate", "secure_rotate"),
                                            "logs.fetch": ("fetch_archived", "fetch_archived")}


@pytest.mark.parametrize("mode", ["vulnerable", "secure"])
def test_rotation_works(agent, mode):
    agent.set_mode(mode)
    listed = run(agent, "logs.list", {})
    assert [log["name"] for log in listed["logs"]] == ["agent.log", "nginx-access.log", "syslog"]
    assert [a["name"] for a in listed["archived"]] == ["agent.log.20261201", "syslog.20261202"]
    for suffix in ("20261203", "2026-12-03"):
        rotated = rotate(agent, suffix, log="syslog")
        assert rotated["status"] == "rotated" and rotated["archivedAs"] == f"syslog.{suffix}"
        assert "adjusting local clock" in fetch(agent, f"syslog.{suffix}")
    assert audit_commands(agent) == [] and agent.status()["solved"] is False


def test_agent_refuses_separators_and_line_breaks(agent):
    for suffix in ("1; id", "1 | id", "1 && id", "1\nid", "1 & id"):
        assert rejected(agent, "logs.rotate", {"logName": "agent.log", "suffix": suffix}) == \
            "suffix may not contain ; | & or line breaks."
    assert rejected(agent, "logs.rotate", {"logName": "agent.log", "suffix": "1" * 81}).startswith("suffix is longer")
    assert rejected(agent, "logs.rotate", {"logName": "../etc", "suffix": "1"}).startswith("logName must be one of")
    assert audit_commands(agent) == []


def test_output_is_never_returned(agent):
    rotated = rotate(agent, "1 $(id)")              # id's words become extra cp arguments: the copy fails
    assert rotated["status"] == "failed" and "uid=" not in str(rotated)
    assert audit_commands(agent) == ["id"] and agent.status()["solved"] is False


def test_redirected_output_served_by_fetch_solves(agent):
    rotated = rotate(agent, PAYLOAD)
    assert rotated["status"] == "rotated" and rotated["archivedAs"] == f"agent.log.{PAYLOAD}"
    assert agent.status()["solved"] is False                 # written, not served yet
    content = fetch(agent, "id.txt")
    assert content.startswith("uid=10001(svc-agent) gid=10001(svc-agent)")
    status = agent.status()
    assert status["solved"] is True and "FetchArchivedLog" in status["evidence"][0]["summary"]


def test_id_output_from_elsewhere_does_not_count(agent):
    (agent.workspace / "archive" / "planted.txt").write_text("uid=0(root) gid=0(root)\n")
    assert fetch(agent, "planted.txt").startswith("uid=0(root)")
    assert agent.status()["solved"] is False


def test_secure_build_blocks_the_same_suffix(agent):
    agent.set_mode("secure")
    for suffix in (PAYLOAD, "1 $(id)", "1 `id`", "x > archive/y"):
        assert rejected(agent, "logs.rotate", {"logName": "agent.log", "suffix": suffix}) == \
            "suffix must be a sequence number (up to 8 digits) or a date (YYYY-MM-DD)."
    assert audit_commands(agent) == []
    assert not (agent.workspace / "archive" / "id.txt").exists()
    assert agent.status()["solved"] is False


def test_fetch_stays_in_the_archive(agent):
    for name in ("../logs/agent.log", "", "..", "missing.log"):
        assert rejected(agent, "logs.fetch", {"name": name}).startswith("No archived log has that name")


def test_reset_restores_the_archive(agent):
    rotate(agent, PAYLOAD)
    fetch(agent, "id.txt")
    agent.reset()
    assert not (agent.workspace / "archive" / "id.txt").exists()
    assert agent.status()["solved"] is False
    assert [a["name"] for a in run(agent, "logs.list", {})["archived"]] == ["agent.log.20261201", "syslog.20261202"]
