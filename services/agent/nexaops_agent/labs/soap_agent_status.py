"""Monitoring-agent status service (auth-agent-01, Debian, /bin/sh = dash).

NexaOps' legacy SOAP service ``/soap/AgentStatus`` answers "is this monitoring agent healthy?" for old
integrations. Every call carries a WS-Security ``UsernameToken``; NexaOps checks the user name and API key and
hands the token's ``wsu:Created`` timestamp to this worker, which refuses stale tokens (a replayed request) before
it reads the agent's status. The caller only learns the status, or that the token was too old.
"""
from __future__ import annotations

import json
import re
import time
from datetime import datetime, timezone

from ..audit import numeric_args
from ..core import str_param
from ..errors import UserError

LAB_ID = "soap-wssecurity-created-timing"

OPERATIONS = {
    "status.list": ("vulnerable_list", "secure_list"),
    "status.get": ("vulnerable_get", "secure_get"),
}

DELAY_SECONDS = 4
MAX_AGE = 300            # a token older than 5 minutes is a replay
MAX_SKEW = 60            # clocks may run up to a minute ahead
CREATED_MESSAGE = "wsu:Created must be a UTC timestamp such as 2026-12-03T08:00:00Z."
CREATED_RE = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z")

SEED_AGENTS = [
    {"name": "fra1-mon-01", "site": "FRA1", "version": "7.4.2", "state": "healthy", "queue_depth": 0, "checks": 142},
    {"name": "fra1-mon-02", "site": "FRA1", "version": "7.4.2", "state": "healthy", "queue_depth": 3, "checks": 139},
    {"name": "ams1-mon-01", "site": "AMS1", "version": "7.3.9", "state": "degraded", "queue_depth": 57, "checks": 88},
    {"name": "lon1-mon-01", "site": "LON1", "version": "7.4.2", "state": "healthy", "queue_depth": 1, "checks": 96},
    {"name": "nyc1-mon-01", "site": "NYC1", "version": "7.2.0", "state": "offline", "queue_depth": 0, "checks": 0},
]


def _store(ws):
    return ws / "agents" / "status.json"


def _agents(ctx):
    try:
        agents = json.loads(_store(ctx.ws).read_text("utf-8"))
    except (OSError, ValueError):
        agents = []
    now = int(time.time())
    for agent in agents:     # heartbeats keep coming while the range runs
        agent["last_heartbeat"] = datetime.fromtimestamp(
            now - agent.pop("heartbeat_lag", 30), timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return agents


def _created(params):
    created = str_param(params, "created").strip()
    if not created or len(created) > 200:
        raise UserError(CREATED_MESSAGE)
    return created


def _freshness(epoch):
    age = time.time() - epoch
    return "fresh" if -MAX_SKEW <= age <= MAX_AGE else "expired"


# ------------------------------------------------------------------------------------------------ token check
def _vulnerable_token(params, ctx):
    created = _created(params)
    # SINK: the timestamp from the SOAP header is pasted into a date command line for /bin/sh. Nothing the
    # shell prints is returned (only "fresh" or "expired"), so an injected command runs blind.
    res = ctx.shell(f'date -u -d "{created}" +%s', timeout=15)
    first = (res.stdout or "").strip().splitlines()[:1]
    if res.returncode != 0 or not first or not first[0].strip().lstrip("-").isdigit():
        raise UserError(CREATED_MESSAGE)
    return _freshness(int(first[0].strip()))


def _secure_token(params, ctx):
    created = _created(params)
    # Parsed as data: a strict ISO 8601 UTC pattern, then datetime. No program, no shell.
    if not CREATED_RE.fullmatch(created):
        raise UserError(CREATED_MESSAGE)
    try:
        stamp = datetime.strptime(created[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)
    except ValueError:
        raise UserError(CREATED_MESSAGE) from None
    return _freshness(stamp.timestamp())


# ------------------------------------------------------------------------------------------------ operations
def _list(token):
    def op(params, ctx):
        state = token(params, ctx)
        if state != "fresh":
            return {"token": state}
        agents = _agents(ctx)
        return {"token": state, "agents": agents, "count": len(agents), "answered_by": ctx.agent_name}
    return op


def _get(token):
    def op(params, ctx):
        name = str_param(params, "agentName").strip()
        state = token(params, ctx)
        if state != "fresh":
            return {"token": state}
        for agent in _agents(ctx):
            if agent["name"] == name:
                return {"token": state, "agent": agent, "answered_by": ctx.agent_name}
        raise UserError("Unknown monitoring agent.")
    return op


vulnerable_list, secure_list = _list(_vulnerable_token), _list(_secure_token)
vulnerable_get, secure_get = _get(_vulnerable_token), _get(_secure_token)


def seed(ws):
    path = _store(ws)
    path.parent.mkdir(parents=True, exist_ok=True)
    agents = [dict(a, heartbeat_lag=lag) for a, lag in zip(SEED_AGENTS, (12, 25, 41, 9, 86400))]
    path.write_text(json.dumps(agents, indent=1), "utf-8")
    return {}


def evaluate(record, ev):
    if record["operation"] not in OPERATIONS or record["elapsed_ms"] < DELAY_SECONDS * 1000:
        return None
    slept = sum(sum(numeric_args(e)) for e in ev.audit if e.command == "sleep")
    if slept >= DELAY_SECONDS:
        return (f"An injected sleep delayed a WS-Security timestamp check by "
                f"{record['elapsed_ms'] / 1000:.1f} s")
    return None
