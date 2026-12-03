"""Monitoring agent SNMP reachability (snmp-agent-01, Alpine, /bin/sh = BusyBox ash) behind ``/soap/SnmpReach``.

Before a device is added to SNMP polling, partner monitoring tools ask the legacy integration whether the agent
can reach it: ``CheckReach(host, community)`` pings the device once from the SNMP agent and returns the output.
NexaOps' SOAP rule set screens the host and community elements of every request for shell characters, so the
agent itself only keeps out what the rule set does not look for: whitespace and command names.
"""
from __future__ import annotations

import json
import re

from ..core import str_param
from ..errors import UserError
from ..validators import require_host

LAB_ID = "soap-snmp-reach-prefix-rules"

OPERATIONS = {
    "snmp.targets": ("list_targets", "list_targets"),
    "snmp.reach": ("vulnerable_reach", "secure_reach"),
}

MAX_HOST = 48
COMMUNITY_RE = re.compile(r"[A-Za-z0-9_.-]{1,32}")
# Device names never contain whitespace, and the agent never pings a command.
WHITESPACE = re.compile(r"[ \t\r\n\v\f]")
COMMAND_WORDS = re.compile(
    r"\b(whoami|id|sh|ash|bash|busybox|cat|uname|hostname|env|printenv|nc|wget|curl|sleep|ls|echo|ps)\b", re.I)

HOST_MESSAGE = "host must be a device host name or IP address."
COMMUNITY_MESSAGE = "community must be one of the communities ListTargets returns."

TARGETS = [
    {"name": "core-sw-01", "host": "fw-01.nexaops.internal", "site": "FRA1", "community": "nexaops-ro"},
    {"name": "db-01", "host": "db-01.nexaops.internal", "site": "FRA1", "community": "nexaops-ro"},
    {"name": "mon-01", "host": "mon-01.nexaops.internal", "site": "FRA1", "community": "monitoring"},
    {"name": "edge-gw-pnq", "host": "edge-gw-pnq.nexaops.internal", "site": "PNQ1", "community": "branch-ro"},
]


def _targets(ctx) -> list[dict]:
    return json.loads(ctx.path("conf", "targets.json").read_text("utf-8"))


def _community(params, ctx) -> str:
    community = str_param(params, "community").strip()
    if not COMMUNITY_RE.fullmatch(community) or community not in {t["community"] for t in _targets(ctx)}:
        raise UserError(COMMUNITY_MESSAGE)
    return community


def _result(host, community, res, ctx):
    return {"host": host, "community": community, "agent": ctx.agent_name,
            "reachable": res.returncode == 0 and not res.timed_out, "exitCode": res.returncode,
            "output": res.output.splitlines()}


def list_targets(params, ctx):
    return {"agent": ctx.agent_name, "targets": _targets(ctx)}


def vulnerable_reach(params, ctx):
    community = _community(params, ctx)
    host = str_param(params, "host").strip()
    if not host or len(host) > MAX_HOST:
        raise UserError(f"host must be 1 to {MAX_HOST} characters.")
    if WHITESPACE.search(host):
        raise UserError("host may not contain whitespace.")
    word = COMMAND_WORDS.search(host)
    if word:
        raise UserError(f"host may not contain the command name '{word.group(0)}'.")
    # The SOAP rule set in front of the service has already screened the request for shell characters.
    # SINK: the host is pasted into a command line for BusyBox ash.
    res = ctx.shell(f"ping -c 1 -W 1 {host}", timeout=10, merge_stderr=True)
    return _result(host, community, res, ctx)


def secure_reach(params, ctx):
    community = _community(params, ctx)
    # A device is a host name or an IP address, checked here whatever the rule set saw; ping gets it as one
    # argument after "--", and no shell is involved.
    host = require_host(str_param(params, "host"), HOST_MESSAGE)
    res = ctx.run(["ping", "-c", "1", "-W", "1", "--", host], timeout=10, merge_stderr=True)
    return _result(host, community, res, ctx)


def seed(ws):
    conf = ws / "conf"
    conf.mkdir(parents=True, exist_ok=True)
    (conf / "targets.json").write_text(json.dumps(TARGETS, indent=1) + "\n")
    (conf / "snmpd.conf").write_text("# NexaOps SNMP agent\nagentaddress udp:161\nrocommunity nexaops-ro\n"
                                     "rocommunity monitoring\nrocommunity branch-ro\n")
    return {}


def evaluate(record, ev):
    if record["operation"] == "snmp.reach" and any(e.command == "whoami" for e in ev.audit):
        return (f"whoami executed on {ev.agent.name} inside an SNMP reachability check: the host element passed "
                "the SOAP rule set under a namespace prefix it does not match")
    return None
