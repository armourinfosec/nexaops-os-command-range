"""Audit trail helper."""
from __future__ import annotations

from flask import g, has_request_context, request

from .db import execute, utcnow


def record(action: str, target: str = "", details: str = "", actor: str | None = None) -> None:
    if actor is None:
        user = g.get("user") if has_request_context() else None
        actor = user["username"] if user else "anonymous"
    ip = (request.remote_addr or "") if has_request_context() else ""
    execute("INSERT INTO audit_log (ts, actor, action, target, ip, details) VALUES (?,?,?,?,?,?)",
            (utcnow(), actor, action, target[:300], ip, details[:500]))
