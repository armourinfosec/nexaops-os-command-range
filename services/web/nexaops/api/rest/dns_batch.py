"""Automation API: DNS lookups (worker: batch-api-01) and the batch endpoint."""
from __future__ import annotations

from urllib.parse import parse_qs, urlsplit

from flask import g, jsonify

from ...db import query
from ..common import AgentError, call_worker, record
from . import ApiError, route

MAX_BATCH = 10
LOOKUP_SCHEMA = {
    "type": "object",
    "required": ["name"],
    "additionalProperties": False,
    "properties": {
        "name": {"type": "string", "maxLength": 253,
                 "pattern": r"^(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*\.?$",
                 "description": "Host name to resolve"},
        "type": {"type": "string", "enum": ["A", "AAAA", "MX", "TXT"], "default": "A"},
    },
}
BATCH_SCHEMA = {
    "type": "object",
    "required": ["requests"],
    "additionalProperties": False,
    "properties": {
        "requests": {
            "type": "array",
            "description": f"Up to {MAX_BATCH} API calls, run in order.",
            "items": {
                "type": "object",
                "required": ["method", "path"],
                "properties": {
                    "id": {"type": "string", "description": "Echoed back in the matching response"},
                    "method": {"type": "string", "enum": ["GET", "POST"]},
                    "path": {"type": "string", "description": "An API path, for example /v2/dns/lookups"},
                    "body": {"type": "object"},
                },
            },
        },
    },
}


# ------------------------------------------------------------------------------------------------ services
def queue_lookup(body: dict) -> tuple[int, dict]:
    name = body.get("name")
    result = call_worker("apibatch", "dns.lookup", {"name": name, "type": body.get("type") or "A"}, user=g.user)
    record("api.dns.lookup", str(name))
    return 202, {"id": result["id"], "status": "accepted"}


def current_user(_args: dict) -> tuple[int, dict]:
    user = g.user
    return 200, {"username": user["username"], "full_name": user["full_name"], "role": user["role"],
                 "email": user["email"]}


def list_hosts(args: dict) -> tuple[int, dict]:
    sql = ("SELECT h.hostname, h.fqdn, h.ip_address, h.os, h.role, h.status, s.code AS site "
           "FROM hosts h JOIN sites s ON s.id = h.site_id WHERE 1=1")
    values = []
    for column, key in (("s.code", "site"), ("h.status", "status")):
        if args.get(key):
            sql += f" AND UPPER({column}) = UPPER(?)"
            values.append(args[key])
    rows = query(sql + " ORDER BY h.hostname", values)
    return 200, {"items": [dict(r) for r in rows], "count": len(rows)}


# The operations a batch may contain, called directly (one HTTP round trip for many calls).
BATCHABLE = {
    ("POST", "/v2/dns/lookups"): queue_lookup,
    ("GET", "/v2/me"): current_user,
    ("GET", "/v2/hosts"): list_hosts,
}


# ------------------------------------------------------------------------------------------------ routes
@route("/v2/dns/lookups", ["POST"], summary="Queue a DNS lookup", tags=["Diagnostics"],
       description=("Resolves a name on the automation resolver so that it is cached before a deployment. "
                    "The lookup is accepted and runs on the resolver; its answer is not returned."),
       body={"schema": LOOKUP_SCHEMA, "content_types": ("application/json",)},
       responses={"202": {"description": "Accepted"}, "422": {"description": "Invalid body"}})
def queue_dns_lookup():
    status, body = queue_lookup(g.api_body)
    return jsonify(body), status


@route("/v2/batch", ["POST"], summary="Send several API calls in one request", tags=["Batch"],
       description=("Runs up to 10 calls in order and returns one response per call, as "
                    "`{\"status\": <HTTP status>, \"body\": {...}}`. Supported calls: "
                    + ", ".join(f"{m} {p}" for m, p in BATCHABLE) + "."),
       body={"schema": BATCH_SCHEMA, "content_types": ("application/json",)},
       responses={"200": {"description": "One response per call, in order"}})
def batch_requests():
    calls = g.api_body.get("requests") or []
    if len(calls) > MAX_BATCH:
        raise ApiError(400, "batch_too_large", f"A batch can contain at most {MAX_BATCH} calls.")
    responses = []
    for call in calls:
        if not isinstance(call, dict):
            call = {}
        status, body = _dispatch(call)
        response = {"status": status, "body": body}
        if "id" in call:
            response["id"] = call["id"]
        responses.append(response)
    return jsonify({"responses": responses})


def _dispatch(call: dict) -> tuple[int, dict]:
    method = str(call.get("method") or "GET").upper()
    url = urlsplit(str(call.get("path") or ""))
    path = url.path[4:] if url.path.startswith("/api/") else url.path
    handler = BATCHABLE.get((method, path.rstrip("/")))
    if handler is None:
        return 404, {"error": {"code": "not_found", "message": f"{method} {url.path} cannot be batched."}}
    if method == "GET":
        args = {k: v[0] for k, v in parse_qs(url.query).items()}
    else:
        args = call.get("body") if isinstance(call.get("body"), dict) else {}
    try:
        return handler(args)
    except AgentError as exc:
        status = {"rejected": 400, "unavailable": 503}.get(exc.kind, 502)
        code = {400: "invalid_request", 503: "service_unavailable"}.get(status, "upstream_error")
        return status, {"error": {"code": code, "message": exc.message}}
