"""What every API feature uses: the calling user and the worker call."""
from __future__ import annotations

from flask import current_app, g, request

from .. import audit
from ..agents import AgentClient, AgentError  # noqa: F401  (re-exported)
from ..apikeys import user_for_key


def key_from_request() -> str:
    auth = request.headers.get("Authorization", "")
    if auth[:7].lower() == "bearer ":
        return auth[7:].strip()
    return request.headers.get("X-API-Key", "").strip()


def authenticate_key():
    """The user whose API key came with this request (Bearer or X-API-Key), or None."""
    user = user_for_key(key_from_request())
    g.user = user
    return user


def call_worker(agent: str, operation: str, params: dict, *, user, timeout: float | None = None) -> dict:
    """Forward a request to the feature's worker, as the web pages do. Raises AgentError."""
    client: AgentClient = current_app.extensions["agents"]
    return client.call(agent, operation, params, user=user["username"], trigger="interactive", timeout=timeout)


def record(action: str, target: str = "", details: str = "") -> None:
    """An audit-log entry for an API call (Administration → Audit log shows them beside the UI's)."""
    user = g.get("user")
    audit.record(action, target, details, actor=user["username"] if user else "anonymous")
