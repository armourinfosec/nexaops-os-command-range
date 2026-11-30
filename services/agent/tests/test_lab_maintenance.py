"""Lab 10 - env-bash-maintenance (bash brace expansion)."""
import pytest

from conftest import audit_commands, debian_only, rejected, run
from nexaops_agent.core import OpContext

pytestmark = debian_only
OP = "maintenance.run"


@pytest.fixture
def agent(make_agent):
    return make_agent("maintenance_bash")


@pytest.mark.parametrize("mode", ["vulnerable", "secure"])
def test_rotate_logs(agent, mode):
    agent.set_mode(mode)
    result = run(agent, OP, {"task": "rotate_logs", "service": "nginx", "retention_days": 7})
    assert result == {**result, "status": "completed", "message": "Log rotation completed for nginx."}
    assert (agent.workspace / "logs" / "nginx" / "access.log").read_text() == ""
    assert (agent.workspace / "logs" / "nginx" / "access.log.1").stat().st_size > 0


@pytest.mark.parametrize("task", ["purge_temp", "rebuild_index", "verify_config"])
def test_other_tasks(agent, task):
    assert run(agent, OP, {"task": task, "service": "nginx", "retention_days": 7})["status"] == "completed"


def test_denylist(agent):
    for payload in ("nginx; uname -a", "nginx;$(uname)", "nginx|uname", "nginx;`uname`"):
        assert rejected(agent, OP, {"task": "rotate_logs", "service": payload, "retention_days": 7}) \
            == "Service name contains invalid characters."


def test_brace_expansion_completes_the_lab(agent):
    result = run(agent, OP, {"task": "rotate_logs", "service": "nginx;{uname,-a};#", "retention_days": 7})
    assert result["status"] == "completed" and "Linux" not in result["message"]
    assert agent.status()["solved"] is True


def test_uname_without_argument_does_not_count(agent):
    run(agent, OP, {"task": "rotate_logs", "service": "nginx;uname;#", "retention_days": 7})
    assert "uname" in audit_commands(agent)
    assert agent.status()["solved"] is False


def test_same_payload_under_dash_does_nothing(agent):
    ctx = OpContext(agent, "dash-check", "t", "interactive")
    res = ctx.shell("true;{uname,-a};#", shell="/bin/sh", timeout=5)
    assert res.returncode == 127 and "not found" in res.stderr


def test_secure_allowlist(agent):
    agent.set_mode("secure")
    assert rejected(agent, OP, {"task": "rotate_logs", "service": "nginx;{uname,-a};#", "retention_days": 7}) \
        == "Select one of the managed services."
    assert audit_commands(agent) == []
