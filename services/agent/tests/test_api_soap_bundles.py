"""Lab 28 - soap-bundle-options-array (configuration bundles, tar options from a SOAP array, no shell)."""
import pytest

from conftest import audit_commands, debian_only, rejected, run

pytestmark = debian_only
BUNDLE = "fra1-mon-01-config.tar"


@pytest.fixture
def agent(make_agent):
    return make_agent("soap_agent_bundles")


def test_seeded_bundles(agent):
    bundles = run(agent, "bundles.list", {})["bundles"]
    assert [b["name"] for b in bundles] == ["ams1-mon-01-config.tar", "fra1-mon-01-config.tar", "plugins-2026.11.tar"]
    assert bundles[1]["files"] == 3


@pytest.mark.parametrize("mode", ["vulnerable", "secure"])
def test_restore_with_documented_options(agent, mode):
    agent.set_mode(mode)
    plain = run(agent, "bundles.restore", {"bundleName": BUNDLE, "options": []})
    assert plain["files"] == ["fra1-mon-01/agent.yaml", "fra1-mon-01/checks/http.yaml", "fra1-mon-01/checks/tcp.yaml"]
    assert plain["exit_code"] == 0 and plain["restored_to"] == "/srv/agent/restore/fra1-mon-01-config"
    stripped = run(agent, "bundles.restore", {"bundleName": BUNDLE, "options": ["--strip-components=1", "-v"]})
    assert stripped["files"] == ["agent.yaml", "checks/http.yaml", "checks/tcp.yaml"]
    assert "fra1-mon-01/agent.yaml" in stripped["output"]
    assert audit_commands(agent) == [] and agent.status()["solved"] is False


def test_to_command_runs_id(agent):
    result = run(agent, "bundles.restore", {"bundleName": BUNDLE, "options": ["--to-command=id"]})
    assert any(line.startswith("uid=10001(svc-agent)") for line in result["output"])
    status = agent.status()
    assert status["solved"] is True and "configuration bundle" in status["evidence"][0]["summary"]


def test_checkpoint_action_also_runs_id(agent):
    run(agent, "bundles.restore", {"bundleName": BUNDLE, "options": ["--checkpoint=1", "--checkpoint-action=exec=id"]})
    assert "id" in audit_commands(agent) and agent.status()["solved"] is True


def test_only_check_is_the_leading_dash(agent):
    assert rejected(agent, "bundles.restore", {"bundleName": BUNDLE, "options": ["id"]}) == \
        "Each option must start with '-': id"
    assert "id" not in audit_commands(agent)


def test_secure_blocks_the_payload(agent):
    agent.set_mode("secure")
    for option in ("--to-command=id", "--checkpoint-action=exec=id", "--use-compress-program=id", "--strip-components=9"):
        message = rejected(agent, "bundles.restore", {"bundleName": BUNDLE, "options": [option]})
        assert message.startswith("Unsupported option") and "--strip-components=0-3" in message
    assert "id" not in audit_commands(agent) and agent.status()["solved"] is False


def test_validation(agent):
    for name in ("", "../bundles/fra1-mon-01-config.tar", "--to-command=id", "missing.tar"):
        assert rejected(agent, "bundles.restore", {"bundleName": name}) == \
            "Unknown bundle. ListBundles shows the available bundles."
    assert rejected(agent, "bundles.restore", {"bundleName": BUNDLE, "options": "-v"}) == \
        "options must be a list of at most 8 tar options."
    assert rejected(agent, "bundles.restore", {"bundleName": BUNDLE, "options": ["-v"] * 9}) == \
        "options must be a list of at most 8 tar options."
