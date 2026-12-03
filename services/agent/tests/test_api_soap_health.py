"""Lab 29 - soap-health-threshold-bash (ServiceHealth.CheckRestarts; bash arithmetic evaluates the threshold)."""
import pytest

from conftest import audit_commands, debian_only, rejected, run
from nexaops_agent.core import OpContext

pytestmark = debian_only
OP = "health.restarts"
PAYLOAD = "x[$(whoami)]"


@pytest.fixture
def agent(make_agent):
    return make_agent("soap_service_health")


def check(agent, limit, service="rabbitmq-server"):
    return run(agent, OP, {"serviceName": service, "maxRestarts": limit})


def test_module_contract():
    from nexaops_agent.labs import soap_service_health
    assert soap_service_health.LAB_ID == "soap-health-threshold-bash"
    assert soap_service_health.OPERATIONS == {"health.services": ("list_services", "list_services"),
                                              "health.restarts": ("vulnerable_check", "secure_check")}


@pytest.mark.parametrize("mode", ["vulnerable", "secure"])
def test_restart_checks_work(agent, mode):
    agent.set_mode(mode)
    listed = run(agent, "health.services", {})
    assert {s["name"]: s["restarts"] for s in listed["services"]}["rabbitmq-server"] == 4
    alert = check(agent, "2")
    assert alert["status"] == "ALERT" and alert["restarts"] == 4
    assert alert["output"] == ["ALERT rabbitmq-server: 4 restarts in the last hour (allowed: 2)"]
    ok = check(agent, "5", service="nginx")
    assert ok["status"] == "OK" and ok["output"] == ["OK nginx: 1 restarts in the last hour (allowed: 5)"]
    assert agent.status()["solved"] is False


def test_threshold_is_an_argument_not_a_command_line(agent):
    """Separators do nothing: the value reaches bash as one argument, never as shell syntax."""
    for payload in ("3; whoami", "3 && whoami", "3 | whoami", "3\nwhoami"):
        check(agent, payload)        # at most an arithmetic syntax error (`3 && whoami` is even valid arithmetic)
    assert any("syntax error" in line for line in check(agent, "3; whoami")["output"])
    assert "whoami" not in audit_commands(agent)
    assert agent.status()["solved"] is False


def test_command_output_shows_in_the_arithmetic_error(agent):
    result = check(agent, "x[$(id)]")
    assert any(line.endswith(": syntax error in expression (error token is \"(svc-agent) gid=10001(svc-agent) "
                             "groups=10001(svc-agent)\")") and "uid=10001(svc-agent)" in line
               for line in result["output"]), result["output"]


@pytest.mark.parametrize("payload", [PAYLOAD, "x[`whoami`]", "a[$(whoami >&2)]+1"])
def test_array_subscript_in_the_threshold_completes_the_lab(agent, payload):
    check(agent, payload)
    assert "whoami" in audit_commands(agent)
    status = agent.status()
    assert status["solved"] is True and "CheckRestarts" in status["evidence"][0]["summary"]


def test_same_value_under_dash_is_only_an_illegal_number(agent):
    ctx = OpContext(agent, "dash-check", "t", "interactive")
    res = ctx.run(["dash", "-c", 'count=4; max="$1"; if [ "$count" -gt "$max" ]; then echo ALERT; else echo OK; fi',
                   "restart-check", PAYLOAD], timeout=5, merge_stderr=True)
    assert "Illegal number: x[$(whoami)]" in res.output
    assert "whoami" not in audit_commands(agent)


def test_secure_blocks_the_payload(agent):
    agent.set_mode("secure")
    for payload in (PAYLOAD, "x[`whoami`]", "3; whoami", "-1", "1e3"):
        assert rejected(agent, OP, {"serviceName": "nginx", "maxRestarts": payload}) == \
            "maxRestarts must be a whole number from 0 to 9999."
    assert "whoami" not in audit_commands(agent)
    assert agent.status()["solved"] is False


@pytest.mark.parametrize("mode", ["vulnerable", "secure"])
def test_validation(agent, mode):
    agent.set_mode(mode)
    assert rejected(agent, OP, {"serviceName": "sshd", "maxRestarts": "3"}).startswith(
        "serviceName must be one of the watched services: nginx, postgresql")
    assert rejected(agent, OP, {"serviceName": "nginx;whoami", "maxRestarts": "3"}).startswith("serviceName must be")
    assert rejected(agent, OP, {"serviceName": "nginx", "maxRestarts": ""}) == "maxRestarts is required."
    assert rejected(agent, OP, {"serviceName": "nginx", "maxRestarts": "9" * 201}) == "maxRestarts is too long."


def test_whoami_outside_a_restart_check_does_not_count(agent):
    agent.set_mode("secure")
    check(agent, "3")
    agent.set_mode("vulnerable")
    run(agent, "health.services", {})
    assert agent.status()["solved"] is False


def test_reset_restores_the_script(agent):
    agent.workspace.joinpath("scripts/restart-check.sh").write_text("#!/bin/bash\necho tampered\n")
    agent.reset()
    assert check(agent, "2")["output"] == ["ALERT rabbitmq-server: 4 restarts in the last hour (allowed: 2)"]
