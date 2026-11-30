"""HTTP client for the NexaOps worker services ("agents")."""
from __future__ import annotations

import json
import socket
import urllib.error
import urllib.request
import uuid

from .config import AGENTS


class AgentError(Exception):
    """Raised when an agent rejects a request or cannot be reached.

    ``kind`` is ``rejected`` (input refused by the service, message is shown to
    the user), ``unavailable`` (service not reachable) or ``error``.
    """

    def __init__(self, message: str, kind: str = "error"):
        super().__init__(message)
        self.message = message
        self.kind = kind


class AgentClient:
    def __init__(self, urls: dict[str, str], api_key: str, timeout: float = 35.0):
        self.urls = dict(urls)
        self.api_key = api_key
        self.timeout = timeout

    def label(self, agent: str) -> str:
        return AGENTS.get(agent, agent)

    def configured(self, agent: str) -> bool:
        return bool(self.urls.get(agent))

    def call(self, agent: str, operation: str, params: dict, *, user: str,
             trigger: str = "interactive", timeout: float | None = None) -> dict:
        url = self.urls.get(agent, "")
        label = self.label(agent)
        if not url:
            raise AgentError(f"The {label.lower()} is not available in this deployment.", "unavailable")
        payload = {
            "params": params,
            "context": {"user": user, "trigger": trigger, "request_id": uuid.uuid4().hex},
        }
        request = urllib.request.Request(
            url.rstrip("/") + "/v1/ops/" + operation,
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json", "X-NexaOps-Agent-Key": self.api_key,
                     "User-Agent": "NexaOps/4.2"},
            method="POST",
        )
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            with opener.open(request, timeout=timeout or self.timeout) as response:
                data = json.loads(response.read().decode("utf-8") or "{}")
        except urllib.error.HTTPError as exc:
            try:
                data = json.loads(exc.read().decode("utf-8") or "{}")
            except (ValueError, OSError):
                data = {}
            if exc.code == 400:
                raise AgentError(data.get("error") or "The request could not be processed.", "rejected") from None
            raise AgentError(f"The {label.lower()} returned an error (HTTP {exc.code}). "
                             "Try again or contact IT Operations.", "error") from None
        except (urllib.error.URLError, socket.timeout, TimeoutError, ConnectionError, OSError, ValueError):
            raise AgentError(f"The {label.lower()} is currently unavailable. Try again in a few minutes.",
                             "unavailable") from None
        if not isinstance(data, dict) or not data.get("ok"):
            message = data.get("error") if isinstance(data, dict) else None
            raise AgentError(message or "The request could not be processed.", "rejected")
        result = data.get("result")
        return result if isinstance(result, dict) else {}
