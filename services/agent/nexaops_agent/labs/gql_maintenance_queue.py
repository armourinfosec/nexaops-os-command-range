"""Maintenance requests from the ops console (maint-gql-01, Debian, GNU bash 5.2).

The ops console's GraphQL mutation ``scheduleMaintenance(input: {...})`` queues a maintenance request: a host, a
window (start, minutes) and a notification (channel, message) for the people who own the host. The queue is
processed by ``runMaintenanceQueue``: each queued request is announced on its channel - one line in the channel's
outbox, which the pager, mail and chat gateways read - and marked sent. The announcement script runs under bash.
"""
from __future__ import annotations

import json
import re
from datetime import datetime, timezone

from ..core import int_param, str_param
from ..errors import UserError
from ..validators import require_host

LAB_ID = "graphql-maintenance-input-object"

OPERATIONS = {
    "maintenance.list": ("list_queue", "list_queue"),
    "maintenance.schedule": ("vulnerable_schedule", "secure_schedule"),
    "maintenance.run": ("vulnerable_run", "secure_run"),
}

CHANNELS = ("pager", "email", "chat")
HOST_MESSAGE = "input.hostName must be a host name or IP address."
START_MESSAGE = "input.window.start must be a UTC time such as 2026-12-05T22:00:00Z."
MINUTES_MESSAGE = "input.window.minutes must be between 15 and 480."
CHANNEL_MESSAGE = "input.notify.channel must be pager, email or chat."
MESSAGE_MESSAGE = "input.notify.message may only contain letters, digits, spaces and . , : / ( ) # @ + _ -"
MESSAGE_RE = re.compile(r"[A-Za-z0-9 .,:/()#@+_-]{1,200}")
START_RE = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(?::\d{2})?Z")

SEED_REQUESTS = [
    {"id": 500, "host": "cache-01.nexaops.internal", "start": "2026-11-28T23:00:00Z", "minutes": 30,
     "channel": "chat", "message": "Redis 7.4.1 patch, replicas first", "status": "sent",
     "sent_at": "2026-11-28T22:30:04Z"},
    {"id": 501, "host": "db-01.nexaops.internal", "start": "2026-12-06T01:00:00Z", "minutes": 90,
     "channel": "pager", "message": "PostgreSQL 16.6 minor upgrade, failover to db-02 first", "status": "queued"},
    {"id": 502, "host": "mq-01.nexaops.internal", "start": "2026-12-07T03:00:00Z", "minutes": 60,
     "channel": "email", "message": "RabbitMQ certificate rotation (CHG-4471)", "status": "queued"},
]


def _now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# ------------------------------------------------------------------------------------------------ storage
def _store(ws):
    return ws / "maintenance" / "queue.json"


def _load(ctx):
    try:
        return json.loads(_store(ctx.ws).read_text("utf-8"))
    except (OSError, ValueError):
        return []


def _save(ctx, requests):
    path = _store(ctx.ws)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(requests, indent=1), "utf-8")
    tmp.replace(path)


def list_queue(params, ctx):
    return {"requests": _load(ctx)}


# ------------------------------------------------------------------------------------------------ schedule
def _request(params):
    host = require_host(str_param(params, "hostName"), HOST_MESSAGE)
    start = str_param(params, "start").strip()
    if not START_RE.fullmatch(start):
        raise UserError(START_MESSAGE)
    minutes = int_param(params, "minutes", 60, 15, 480, MINUTES_MESSAGE)
    channel = str_param(params, "channel").strip().lower()
    if channel not in CHANNELS:
        raise UserError(CHANNEL_MESSAGE)
    # Messages are one line on the pager.
    message = " ".join(str_param(params, "message").split())
    if not message:
        raise UserError("input.notify.message is required.")
    if len(message) > 200:
        raise UserError("input.notify.message may be at most 200 characters.")
    return {"host": host, "start": start, "minutes": minutes, "channel": channel, "message": message}


def _queue(ctx, request):
    with ctx.agent.lock:
        requests = _load(ctx)
        request = dict(request, id=max([r["id"] for r in requests] or [499]) + 1, status="queued",
                       requested_by=ctx.user, requested_at=_now())
        requests.append(request)
        _save(ctx, requests)
    return request


def vulnerable_schedule(params, ctx):
    # NexaOps checked the host against the inventory and the channel against its enum; the message is queued
    # as sent.
    return _queue(ctx, _request(params))


def secure_schedule(params, ctx):
    request = _request(params)
    if not MESSAGE_RE.fullmatch(request["message"]):
        raise UserError(MESSAGE_MESSAGE)
    return _queue(ctx, request)


# ------------------------------------------------------------------------------------------------ run
def _deliver(ctx, request, lines):
    outbox = ctx.path("outbox", f"{request['channel']}.log")
    with outbox.open("a", encoding="utf-8") as handle:
        for line in lines:
            handle.write(f"{_now()} {line}\n")
    return {"id": request["id"], "host": request["host"], "channel": request["channel"], "status": "sent",
            "notification": lines}


def _process(ctx, announce):
    with ctx.agent.lock:
        queued = [r for r in _load(ctx) if r.get("status") == "queued"]
    deliveries = []
    for request in queued:
        try:
            deliveries.append(_deliver(ctx, request, announce(request)))
        except UserError as exc:    # one bad request is held back; the rest of the queue still goes out
            deliveries.append({"id": request["id"], "host": request.get("host", ""),
                               "channel": request.get("channel", ""), "status": "held", "notification": [],
                               "reason": exc.message})
    with ctx.agent.lock:
        requests = _load(ctx)
        outcome = {d["id"]: d for d in deliveries}
        for request in requests:
            if request["id"] in outcome:
                request["status"] = outcome[request["id"]]["status"]
                if request["status"] == "sent":
                    request["sent_at"] = _now()
                else:
                    request["reason"] = outcome[request["id"]]["reason"]
        _save(ctx, requests)
    return {"processed": len(deliveries), "deliveries": deliveries, "agent": ctx.agent_name}


def vulnerable_run(params, ctx):
    def announce(request):
        # SINK (second order): the message queued by an earlier scheduleMaintenance is only now pasted into a
        # command line for bash, inside double quotes.
        res = ctx.shell(f'printf "%s\\n" "[{request["channel"]}] Maintenance {request["host"]} {request["start"]} '
                        f'({request["minutes"]} min): {request["message"]}"',
                        shell="/bin/bash", timeout=10, merge_stderr=True)
        return res.output.splitlines()

    return _process(ctx, announce)


def secure_run(params, ctx):
    def announce(request):
        # Queued data is still user input: check it again where it is used, and build the line natively.
        host = require_host(str(request.get("host", "")), HOST_MESSAGE)
        message = str(request.get("message", ""))
        if not MESSAGE_RE.fullmatch(message) or request.get("channel") not in CHANNELS:
            raise UserError(MESSAGE_MESSAGE)
        return [f"[{request['channel']}] Maintenance {host} {request['start']} ({request['minutes']} min): {message}"]

    return _process(ctx, announce)


def seed(ws):
    path = _store(ws)
    path.parent.mkdir(parents=True, exist_ok=True)
    (ws / "outbox").mkdir(parents=True, exist_ok=True)
    requests = [dict(r, requested_by="change-mgmt", requested_at="2026-11-27T09:00:00Z") for r in SEED_REQUESTS]
    path.write_text(json.dumps(requests, indent=1), "utf-8")
    for channel in CHANNELS:
        (ws / "outbox" / f"{channel}.log").write_text("", "utf-8")
    return {}


def evaluate(record, ev):
    if record["operation"] == "maintenance.run" and any(e.command == "whoami" for e in ev.audit):
        return f"whoami executed on {ev.agent.name} when the queued maintenance requests were announced"
    return None
