"""HTTP clients for the agents' control API and the business app's internal API.

Only the standard library is used so the academy also runs on a bare host Python
for local previews (agents then simply report as offline).
"""
from __future__ import annotations

import json
import urllib.error
import urllib.request


class ServiceError(Exception):
    """A dependency was unreachable or answered with an error."""

    def __init__(self, message: str, status: int | None = None):
        super().__init__(message)
        self.status = status


def _request(method: str, url: str, token: str, body: dict | None, timeout: float) -> dict:
    data = None
    headers = {"Accept": "application/json", "X-Lab-Control-Token": token}
    if body is not None:
        data = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read()
    except urllib.error.HTTPError as exc:
        detail = ""
        try:
            detail = json.loads(exc.read() or b"{}").get("error", "")
        except ValueError:
            pass
        raise ServiceError(detail or f"HTTP {exc.code}", status=exc.code) from None
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        reason = getattr(exc, "reason", exc)
        raise ServiceError(f"unreachable ({reason})") from None
    try:
        return json.loads(raw or b"{}")
    except ValueError:
        raise ServiceError("invalid JSON response") from None


class AgentClient:
    """Control API of one lab agent (Appendix A.4)."""

    def __init__(self, base_url: str, token: str, timeout: float = 4.0, reset_timeout: float = 20.0):
        self.base_url = base_url.rstrip("/")
        self.token = token
        self.timeout = timeout
        self.reset_timeout = reset_timeout

    @property
    def deployed(self) -> bool:
        return bool(self.base_url)

    def _call(self, method: str, path: str, body: dict | None = None, timeout: float | None = None) -> dict:
        if not self.base_url:
            raise ServiceError("not deployed on this host")
        return _request(method, self.base_url + path, self.token, body, timeout or self.timeout)

    def health(self) -> dict:
        return self._call("GET", "/healthz", timeout=2.5)

    def status(self) -> dict:
        return self._call("GET", "/v1/control/status")

    def info(self) -> dict:
        return self._call("GET", "/v1/control/info", timeout=6.0)

    def reset(self) -> dict:
        return self._call("POST", "/v1/control/reset", {}, timeout=self.reset_timeout)

    def set_mode(self, mode: str) -> dict:
        if mode not in ("vulnerable", "secure"):
            raise ValueError("mode must be vulnerable or secure")
        return self._call("POST", "/v1/control/mode", {"mode": mode})


class WebClient:
    """NexaOps internal fixture API (Appendix A.5)."""

    def __init__(self, base_url: str, token: str, timeout: float = 15.0):
        self.base_url = base_url.rstrip("/")
        self.token = token
        self.timeout = timeout

    def health(self) -> dict:
        return _request("GET", self.base_url + "/internal/healthz", self.token, None, 2.5)

    def restore(self, datasets: list[str]) -> dict:
        return _request("POST", self.base_url + "/internal/fixtures/restore", self.token,
                        {"datasets": list(datasets)}, self.timeout)
