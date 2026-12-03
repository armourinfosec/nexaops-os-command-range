"""Lab 16 - rest-upload-path-filename (Automation API file intake, Alpine, BusyBox ash)."""
import hashlib
import os

import pytest

from conftest import alpine_only, audit_commands, b64, rejected, run

pytestmark = alpine_only
OP = "files.ingest"
DATA = b"interval=60\nupstream=collector.nexaops.internal:8443\n"


@pytest.fixture
def agent(make_agent):
    return make_agent("api_file_ingest")


def test_image_has_no_bash():
    assert not os.path.exists("/bin/bash") and os.path.realpath("/bin/sh") == "/bin/busybox"


@pytest.mark.parametrize("mode", ["vulnerable", "secure"])
def test_upload_is_checked_and_listed(agent, mode):
    agent.set_mode(mode)
    result = run(agent, OP, {"name": "agent-fra1.conf", "content_b64": b64(DATA)})
    assert result["sha256"] == hashlib.sha256(DATA).hexdigest() and result["size"] == len(DATA)
    assert result["exit_code"] == 0 and result["checks"][0].endswith("inbox/agent-fra1.conf")
    names = [f["name"] for f in run(agent, "files.list", {})["files"]]
    assert "agent-fra1.conf" in names and "agent.conf" in names
    assert agent.status()["solved"] is False


@pytest.mark.parametrize("name", ['x";id;"', 'x";id #', "$(id)", 'x"\nid\n"'])
def test_name_from_the_path_completes_the_lab(agent, name):
    result = run(agent, OP, {"name": name, "content_b64": b64(DATA)})
    assert any("uid=10001(svc-agent)" in line for line in result["checks"])
    status = agent.status()
    assert status["solved"] is True and "Automation API" in status["evidence"][0]["summary"]


def test_secure_blocks_the_payload(agent):
    agent.set_mode("secure")
    for name in ('x";id;"', "$(id)", "-rf", ".hidden", "a b"):
        assert rejected(agent, OP, {"name": name, "content_b64": b64(DATA)}) == \
            "The file name may only contain letters, digits, dots, dashes and underscores."
    assert "id" not in audit_commands(agent)
    assert agent.status()["solved"] is False


def test_validation(agent):
    for name in ("", "..", "../x", "a/b"):
        assert rejected(agent, OP, {"name": name, "content_b64": b64(DATA)}) == "The file name is not valid."
    assert rejected(agent, OP, {"name": "a.txt", "content_b64": ""}) == "The file content is missing."
