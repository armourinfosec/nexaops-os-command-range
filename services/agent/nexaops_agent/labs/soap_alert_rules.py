"""Monitoring agent alert rules (alerts-agent-01, Debian, bash) behind ``/soap/AlertRules``.

An alert rule watches one metric against a threshold. When it fires — or when an operator tests it — the agent
pipes the notification text to its notifier, ``nxo-notify``, with the rule's notification address. The address is
not a body parameter: the legacy integration takes it from the WS-Addressing ``ReplyTo`` header of the request
that created the rule ("reply to this endpoint when the rule fires"), and stores it with the rule.
"""
from __future__ import annotations

import json
import re

from ..core import str_param
from ..errors import UserError

LAB_ID = "soap-alert-rule-replyto"

OPERATIONS = {
    "rules.list": ("list_rules", "list_rules"),
    "rules.create": ("vulnerable_create", "secure_create"),
    "rules.test": ("vulnerable_test", "secure_test"),
}

DEFAULT_ADDRESS = "urn:nexaops:notify:ops-oncall"
METRICS = ("cpu_percent", "memory_percent", "disk_used_percent", "load_15m", "http_5xx_rate", "queue_depth")
NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9 ._-]{0,59}")
RULE_RE = re.compile(r"AR-[0-9]{3}")
MAX_ADDRESS = 100
MAX_RULES = 40
# The checks the address had to pass in the first version of the integration: a known scheme and none of the
# characters that "could be dangerous".
FORBIDDEN = (" ", ";", "&", "|", "`", "$(")
# Secure: a whole-value match on what a notification address really is.
ADDRESS_RE = re.compile(r"urn:nexaops:notify:[a-z0-9][a-z0-9._-]{0,60}"
                        r"|http://[a-z0-9][a-z0-9.-]{0,62}(:[0-9]{2,5})?(/[A-Za-z0-9._~-]{1,40}){0,4}")

NOTIFIER = """\
#!/bin/sh
# nxo-notify ADDRESS - deliver the notification read from standard input to ADDRESS.
addr="$1"
[ -n "$addr" ] || { echo "nxo-notify: no address given" >&2; exit 64; }
msg=$(cat)
case "$addr" in
  urn:nexaops:notify:*) channel="on-call routing" ;;
  http://*) channel="webhook queue" ;;
  *) echo "nxo-notify: unsupported address: $addr" >&2; exit 65 ;;
esac
printf '%s\\t%s\\t%s\\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$addr" "$msg" >> state/notifications.log
echo "nxo-notify: delivered to $addr ($channel)"
"""

SEED_RULES = {
    "AR-101": {"name": "Disk usage on backup-01", "metric": "disk_used_percent", "threshold": 85,
               "address": DEFAULT_ADDRESS, "created_by": "dana.whitfield"},
    "AR-102": {"name": "API 5xx rate", "metric": "http_5xx_rate", "threshold": 5,
               "address": "http://hooks.nexaops.internal/alerts/api", "created_by": "dana.whitfield"},
    "AR-103": {"name": "Scheduler queue depth", "metric": "queue_depth", "threshold": 200,
               "address": "urn:nexaops:notify:platform-team", "created_by": "marcus.chen"},
}


def _rules(ctx) -> dict:
    try:
        return json.loads(ctx.path("state", "rules.json").read_text("utf-8"))
    except (OSError, ValueError):
        return {}


def _save(ctx, rules: dict) -> None:
    ctx.path("state", "rules.json").write_text(json.dumps(rules, indent=1), "utf-8")


def _summary(rule_id: str, rule: dict) -> dict:
    return {"ruleId": rule_id, "name": rule["name"], "metric": rule["metric"], "threshold": rule["threshold"],
            "notifyAddress": rule["address"], "createdBy": rule.get("created_by", "")}


def list_rules(params, ctx):
    return {"rules": [_summary(rule_id, rule) for rule_id, rule in _rules(ctx).items()]}


def _body(params) -> tuple[str, str, int]:
    name = str_param(params, "name").strip()
    metric = str_param(params, "metric").strip()
    if not NAME_RE.fullmatch(name):
        raise UserError("name must be 1 to 60 letters, digits, spaces, dots, underscores or hyphens.")
    if metric not in METRICS:
        raise UserError(f"metric must be one of {', '.join(METRICS)}.")
    try:
        threshold = int(str_param(params, "threshold").strip())
    except ValueError:
        raise UserError("threshold must be an integer.") from None
    if not 0 <= threshold <= 100000:
        raise UserError("threshold must be between 0 and 100000.")
    return name, metric, threshold


def _address(params) -> str:
    address = str_param(params, "replyTo").strip()
    return address or DEFAULT_ADDRESS


def _store(ctx, name, metric, threshold, address) -> dict:
    rules = _rules(ctx)
    if len(rules) >= MAX_RULES:
        raise UserError(f"The agent holds at most {MAX_RULES} rules. Reset the lab environment to clear them.")
    rule_id = f"AR-{101 + len(rules)}"
    rules[rule_id] = {"name": name, "metric": metric, "threshold": threshold, "address": address,
                      "created_by": ctx.user}
    _save(ctx, rules)
    return _summary(rule_id, rules[rule_id])


def vulnerable_create(params, ctx):
    name, metric, threshold = _body(params)
    address = _address(params)
    if not address.startswith(("http://", "urn:")):
        raise UserError("The ReplyTo address must be an http:// URL or a urn: name.")
    if len(address) > MAX_ADDRESS or any(bad in address for bad in FORBIDDEN):
        raise UserError("The ReplyTo address may not contain spaces, ; & | ` or $( and is limited to "
                        f"{MAX_ADDRESS} characters.")
    return _store(ctx, name, metric, threshold, address)


def secure_create(params, ctx):
    name, metric, threshold = _body(params)
    address = _address(params)
    if not ADDRESS_RE.fullmatch(address):
        raise UserError("The ReplyTo address must be urn:nexaops:notify:<channel> or an http:// URL "
                        "(letters, digits, . _ ~ - and /).")
    return _store(ctx, name, metric, threshold, address)


def _rule(ctx, params) -> tuple[str, dict]:
    rule_id = str_param(params, "ruleId").strip().upper()
    rules = _rules(ctx)
    if not RULE_RE.fullmatch(rule_id) or rule_id not in rules:
        raise UserError("Unknown rule. ListRules returns the rules of this agent.")
    return rule_id, rules[rule_id]


def _reply(rule_id: str, rule: dict, res) -> dict:
    lines = [line for line in res.output.splitlines() if line.strip()][-20:]
    return {"ruleId": rule_id, "notifyAddress": rule["address"], "delivered": res.returncode == 0 and not res.timed_out,
            "exitCode": res.returncode, "output": lines, "agent": ""}


def vulnerable_test(params, ctx):
    rule_id, rule = _rule(ctx, params)
    message = f"Rule {rule_id} ({rule['name']}): test notification"
    # SINK: the stored ReplyTo address is pasted into a bash command line after the notifier's name.
    res = ctx.shell(f"printf '%s\\n' \"{message}\" | sh bin/nxo-notify {rule['address']}", shell="/bin/bash",
                    timeout=10, merge_stderr=True)
    reply = _reply(rule_id, rule, res)
    reply["agent"] = ctx.agent_name
    return reply


def secure_test(params, ctx):
    rule_id, rule = _rule(ctx, params)
    if not ADDRESS_RE.fullmatch(rule["address"]):
        raise UserError(f"Rule {rule_id} has an invalid notification address; recreate it.")
    message = f"Rule {rule_id} ({rule['name']}): test notification\n"
    # The address is one argument ("$1") of a fixed script; the message goes to the notifier's standard input.
    ctx.path("state", "outbox.txt").write_text(message, "utf-8")
    res = ctx.run(["sh", "-c", 'sh bin/nxo-notify "$1" < state/outbox.txt', "nxo-notify", rule["address"]],
                  timeout=10, merge_stderr=True)
    reply = _reply(rule_id, rule, res)
    reply["agent"] = ctx.agent_name
    return reply


def seed(ws):
    (ws / "bin").mkdir(parents=True, exist_ok=True)
    (ws / "bin" / "nxo-notify").write_text(NOTIFIER)
    state = ws / "state"
    state.mkdir(parents=True, exist_ok=True)
    (state / "rules.json").write_text(json.dumps(SEED_RULES, indent=1))
    (state / "notifications.log").write_text("")
    return {}


def evaluate(record, ev):
    if record["operation"] == "rules.test" and any(e.command == "whoami" for e in ev.audit):
        return (f"whoami executed on {ev.agent.name} while bash piped a rule's test notification to nxo-notify "
                "(the stored WS-Addressing ReplyTo address)")
    return None
