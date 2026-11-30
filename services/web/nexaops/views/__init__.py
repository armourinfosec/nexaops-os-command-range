"""Blueprints of the NexaOps web application."""
from __future__ import annotations

from flask import current_app, g

from ..agents import AgentClient, AgentError  # noqa: F401  (re-exported)


def agents() -> AgentClient:
    return current_app.extensions["agents"]


def call_agent(agent: str, operation: str, params: dict, timeout: float | None = None) -> dict:
    return agents().call(agent, operation, params, user=g.user["username"], trigger="interactive",
                         timeout=timeout)


def int_or(value, default=None, lo=None, hi=None):
    try:
        n = int(str(value).strip())
    except (TypeError, ValueError):
        return default
    if lo is not None and n < lo:
        return default
    if hi is not None and n > hi:
        return default
    return n
