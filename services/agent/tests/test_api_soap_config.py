"""Lab 25 - soap-config-upload-base64 (AgentConfig.UploadConfig, dash)."""
import pytest

from conftest import audit_commands, b64, debian_only, rejected, run

pytestmark = debian_only
OP = "config.upload"
CONFIG = b"# rollout\ninterval=60\nretries=3\nlog_level=debug\n"


@pytest.fixture
def agent(make_agent):
    return make_agent("soap_agent_config")


def test_module_contract():
    from nexaops_agent.labs import soap_agent_config
    assert soap_agent_config.LAB_ID == "soap-config-upload-base64"
    assert soap_agent_config.OPERATIONS["config.upload"] == ("vulnerable_upload", "secure_upload")


@pytest.mark.parametrize("mode", ["vulnerable", "secure"])
def test_upload_works(agent, mode):
    agent.set_mode(mode)
    result = run(agent, OP, {"fileName": "fra1-agent.conf", "content_b64": b64(CONFIG)})
    assert result["settings"] == 3 and result["size"] == len(CONFIG)
    assert result["preview"] == ["# rollout", "interval=60", "retries=3", "log_level=debug"]
    assert (agent.workspace / "staging" / "fra1-agent.conf").read_bytes() == CONFIG
    listed = [f["fileName"] for f in run(agent, "config.list", {})["files"]]
    assert "fra1-agent.conf" in listed and "agent-defaults.conf" in listed
    assert agent.status()["solved"] is False


@pytest.mark.parametrize("name", ['agent.conf";id;"', "agent$(id).conf", "agent.conf`id`"])
def test_file_name_payload_completes_the_lab(agent, name):
    result = run(agent, OP, {"fileName": name, "content_b64": b64(CONFIG)})
    assert any("uid=10001(svc-agent)" in line for line in result["preview"]) or "id" in audit_commands(agent)
    status = agent.status()
    assert status["solved"] is True and "UploadConfig" in status["evidence"][0]["summary"]


def test_quote_break_shows_id_output_in_the_preview(agent):
    result = run(agent, OP, {"fileName": 'agent.conf";id;"', "content_b64": b64(CONFIG)})
    assert any(line.startswith("uid=10001(svc-agent)") for line in result["preview"])


def test_secure_blocks_the_payload(agent):
    agent.set_mode("secure")
    assert rejected(agent, OP, {"fileName": 'agent.conf";id;"', "content_b64": b64(CONFIG)}).startswith(
        "fileName may only contain")
    assert rejected(agent, OP, {"fileName": "agent$(id).conf", "content_b64": b64(CONFIG)})
    assert "id" not in audit_commands(agent)
    assert agent.status()["solved"] is False


def test_validation(agent):
    assert rejected(agent, OP, {"fileName": "a.conf", "content_b64": "not base64!"}) == \
        "content must be base64 (xsd:base64Binary)."
    assert rejected(agent, OP, {"fileName": "a.conf", "content_b64": b64(b"x" * (64 * 1024 + 1))}) == \
        "content must be base64 (xsd:base64Binary) of at most 64 KB."
    assert rejected(agent, OP, {"fileName": "../a.conf", "content_b64": b64(CONFIG)}) == \
        "fileName is not a valid file name."
    assert rejected(agent, OP, {"fileName": "", "content_b64": b64(CONFIG)}) == "fileName is not a valid file name."
    assert rejected(agent, OP, {"fileName": "a.conf", "content_b64": ""}) == "content is empty."
