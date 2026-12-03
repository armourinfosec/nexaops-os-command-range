"""Lab 48 - soap-alert-rule-replyto (a stored WS-Addressing ReplyTo address reaches a bash command line)."""
import pytest

from conftest import audit_commands, debian_only, rejected, run

pytestmark = debian_only

PAYLOAD = "urn:nexaops:notify:ops-oncall\nwhoami"
RULE = {"name": "Disk on web-03", "metric": "disk_used_percent", "threshold": "90"}


@pytest.fixture
def agent(make_agent):
    return make_agent("soap_alert_rules")


def create(agent, address="", **body):
    return run(agent, "rules.create", {**RULE, **body, "replyTo": address})


@pytest.mark.parametrize("mode", ["vulnerable", "secure"])
def test_rules_are_created_and_tested(agent, mode):
    agent.set_mode(mode)
    assert [r["ruleId"] for r in run(agent, "rules.list", {})["rules"]] == ["AR-101", "AR-102", "AR-103"]
    rule = create(agent)
    assert rule == {"ruleId": "AR-104", "name": "Disk on web-03", "metric": "disk_used_percent", "threshold": 90,
                    "notifyAddress": "urn:nexaops:notify:ops-oncall", "createdBy": "marcus.chen"}
    hook = create(agent, "http://hooks.nexaops.internal/alerts/web", name="Web 5xx", metric="http_5xx_rate")
    assert hook["ruleId"] == "AR-105" and hook["notifyAddress"] == "http://hooks.nexaops.internal/alerts/web"
    tested = run(agent, "rules.test", {"ruleId": "ar-105"})
    assert tested["delivered"] is True and tested["exitCode"] == 0 and tested["agent"] == "test-agent"
    assert tested["output"] == ["nxo-notify: delivered to http://hooks.nexaops.internal/alerts/web (webhook queue)"]
    log = agent.workspace.joinpath("state", "notifications.log").read_text()
    assert "http://hooks.nexaops.internal/alerts/web\tRule AR-105 (Web 5xx): test notification" in log
    assert run(agent, "rules.test", {"ruleId": "AR-101"})["output"][0].endswith("(on-call routing)")
    assert audit_commands(agent) == [] and agent.status()["solved"] is False


def test_address_check_refuses_the_listed_characters(agent):
    for address in ("ftp://x", "urn:x;whoami", "urn:x&&whoami", "urn:x|whoami", "urn:x`whoami`", "urn:x$(whoami)",
                    "urn:x whoami", "urn:" + "a" * 100):
        assert rejected(agent, "rules.create", {**RULE, "replyTo": address}).startswith("The ReplyTo address")
    assert len(run(agent, "rules.list", {})["rules"]) == 3


def test_a_line_break_in_the_reply_address_runs_on_test(agent):
    rule = create(agent, PAYLOAD)
    assert rule["notifyAddress"] == PAYLOAD
    assert audit_commands(agent) == [] and agent.status()["solved"] is False   # stored, nothing ran yet
    tested = run(agent, "rules.test", {"ruleId": rule["ruleId"]})
    assert tested["output"][0] == "nxo-notify: delivered to urn:nexaops:notify:ops-oncall (on-call routing)"
    assert len(tested["output"]) == 2                                          # and whoami's answer
    assert audit_commands(agent) == ["whoami"]
    status = agent.status()
    assert status["solved"] is True and "ReplyTo" in status["evidence"][0]["summary"]


def test_secure_refuses_the_address_and_never_runs_it(agent):
    agent.set_mode("secure")
    for address in (PAYLOAD, "urn:nexaops:notify:ops-oncall\twhoami", "http://x/a>b", "urn:x", "http://"):
        assert rejected(agent, "rules.create", {**RULE, "replyTo": address}).startswith("The ReplyTo address must be")
    # A rule stored while the build was vulnerable is not run by the secure build either.
    agent.set_mode("vulnerable")
    rule = create(agent, PAYLOAD)
    agent.set_mode("secure")
    assert rejected(agent, "rules.test", {"ruleId": rule["ruleId"]}).endswith("recreate it.")
    assert audit_commands(agent) == [] and agent.status()["solved"] is False


def test_validation(agent):
    assert rejected(agent, "rules.create", {**RULE, "name": "a;b"}).startswith("name must be")
    assert rejected(agent, "rules.create", {**RULE, "metric": "uptime"}).startswith("metric must be one of")
    assert rejected(agent, "rules.create", {**RULE, "threshold": "9x"}) == "threshold must be an integer."
    assert rejected(agent, "rules.create", {**RULE, "threshold": "-1"}).startswith("threshold must be between")
    for rule_id in ("", "AR-999", "AR-1011", "../state"):
        assert rejected(agent, "rules.test", {"ruleId": rule_id}).startswith("Unknown rule.")


def test_reset_restores_the_seeded_rules(agent):
    create(agent, PAYLOAD)
    agent.reset()
    assert [r["ruleId"] for r in run(agent, "rules.list", {})["rules"]] == ["AR-101", "AR-102", "AR-103"]
