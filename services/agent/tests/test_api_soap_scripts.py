"""Lab 30 - soap-check-script-fault-oracle (stdout discarded; the error stream of a failed check comes back)."""
import pytest

from conftest import debian_only, rejected, run

pytestmark = debian_only
OP = "checks.validate"
PAYLOAD = "application.log 5; cat conf/scripts-signing.key >&2; exit 3"


@pytest.fixture
def agent(make_agent):
    return make_agent("soap_check_scripts")


@pytest.mark.parametrize("mode", ["vulnerable", "secure"])
def test_list_and_validate(agent, mode):
    agent.set_mode(mode)
    names = [c["name"] for c in run(agent, "checks.list", {})["checks"]]
    assert names == ["log-errors", "backup-age", "disk-usage"]
    assert run(agent, OP, {"checkName": "log-errors", "arguments": "application.log 5"}) == {
        "checkName": "log-errors", "valid": True}
    assert run(agent, OP, {"checkName": "backup-age", "arguments": "operations 24"})["valid"] is True
    assert run(agent, OP, {"checkName": "disk-usage", "arguments": "/ 100"})["valid"] is True
    failed = run(agent, OP, {"checkName": "log-errors", "arguments": "application.log 1"})
    assert failed["valid"] is False and failed["exitCode"] == 2
    if mode == "vulnerable":
        assert failed["errors"] == ["log-errors: application.log has 3 error lines (limit 1)"]
    else:
        assert failed["errors"] == []
    assert rejected(agent, OP, {"checkName": "cleanup", "arguments": ""}).startswith("Unknown check 'cleanup'.")
    assert agent.status()["solved"] is False


def test_standard_output_is_discarded(agent):
    result = run(agent, OP, {"checkName": "log-errors", "arguments": "application.log 5; cat conf/scripts-signing.key"})
    assert result == {"checkName": "log-errors", "valid": True}
    assert agent.status()["solved"] is False


def test_error_stream_returns_the_signing_key(agent):
    key = agent.state["secrets"]["signing_key"]
    result = run(agent, OP, {"checkName": "log-errors", "arguments": PAYLOAD})
    assert result["valid"] is False and result["exitCode"] == 3 and result["errors"] == [key]
    state = agent.status()
    assert state["solved"] is True and "signing key" in state["evidence"][-1]["summary"]


def test_secure_build_refuses_shell_syntax(agent):
    agent.set_mode("secure")
    message = rejected(agent, OP, {"checkName": "log-errors", "arguments": PAYLOAD})
    assert message.startswith("arguments must be up to 8 values")
    for arguments in ("application.log 5 $(id)", "application.log 5 `id`", "application.log 5|id", "application.log 5 &&id"):
        rejected(agent, OP, {"checkName": "log-errors", "arguments": arguments})
    result = run(agent, OP, {"checkName": "log-errors", "arguments": "../conf/scripts-signing.key max"})
    assert result == {"checkName": "log-errors", "valid": False, "exitCode": 64, "errors": []}
    assert "max errors must be a number" in (agent.workspace / "logs" / "validate.log").read_text()
    assert agent.status()["solved"] is False


def test_reset_rotates_the_key(agent):
    first = agent.state["secrets"]["signing_key"]
    run(agent, OP, {"checkName": "log-errors", "arguments": PAYLOAD})
    assert agent.status()["solved"] is True
    agent.reset()
    assert agent.state["secrets"]["signing_key"] != first and agent.status()["solved"] is False
