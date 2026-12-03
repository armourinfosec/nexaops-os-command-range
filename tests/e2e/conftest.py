"""Shared helpers for the end-to-end tests.

The tests run in a container on the lab network. They drive NexaOps (web:8000) the way a
learner does in a browser, and they read lab state through the OpsRange Academy, which asks
each lab agent for its completion evidence. Nothing here executes commands locally.
"""
from __future__ import annotations

import html
import os
import re
import struct
import time
import zlib

import pytest
import requests

WEB = os.environ.get("WEB_URL", "http://web:8000").rstrip("/")
ACADEMY = os.environ.get("ACADEMY_URL", "http://academy:8100").rstrip("/")
PASSWORD = os.environ.get("LAB_ACCOUNT_PASSWORD", "NexaOps!2026")
CONTROL_TOKEN = os.environ.get("LAB_CONTROL_TOKEN", "")

_META_CSRF = re.compile(r'<meta name="csrf-token" content="([^"]+)"')
_INPUT_CSRF = re.compile(r'name="csrf_token"\s+value="([^"]+)"|value="([^"]+)"\s+name="csrf_token"')


def csrf_from(text: str) -> str:
    match = _META_CSRF.search(text) or _INPUT_CSRF.search(text)
    assert match, "no CSRF token on page"
    return next(group for group in match.groups() if group)


def console_text(page: str) -> str:
    """Text of every console/output block on a NexaOps page, HTML-unescaped."""
    blocks = re.findall(r"<pre[^>]*>(.*?)</pre>", page, flags=re.S)
    return html.unescape("\n".join(blocks))


def png_bytes(width: int = 48, height: int = 32) -> bytes:
    """A small valid RGB PNG (no external libraries)."""
    rows = b"".join(b"\x00" + b"".join(bytes((x * 5 % 256, y * 7 % 256, 160)) for x in range(width))
                    for y in range(height))

    def chunk(kind: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data) & 0xFFFFFFFF)

    header = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", header) + chunk(b"IDAT", zlib.compress(rows)) + chunk(b"IEND", b"")


class NexaOps:
    """A signed-in NexaOps browser session."""

    def __init__(self, username: str):
        self.s = requests.Session()
        self.username = username
        page = self.s.get(f"{WEB}/login", timeout=30)
        response = self.s.post(f"{WEB}/login", data={"username": username, "password": PASSWORD,
                                                     "csrf_token": csrf_from(page.text)},
                               allow_redirects=False, timeout=30)
        assert response.status_code in (302, 303), f"login failed for {username}: {response.status_code}"
        self.token = csrf_from(self.s.get(f"{WEB}/dashboard", timeout=30).text)

    def get(self, path: str, **kw):
        kw.setdefault("timeout", 60)
        return self.s.get(WEB + path, **kw)

    def post(self, path: str, data=None, files=None, **kw):
        kw.setdefault("timeout", 60)
        data = dict(data or {})
        data["csrf_token"] = self.token
        return self.s.post(WEB + path, data=data, files=files, **kw)

    def upload(self, folder: str, name: str, content: bytes, content_type="application/octet-stream"):
        r = self.post("/files/upload", data={"folder": folder, "description": ""},
                      files={"file": (name, content, content_type)}, allow_redirects=False)
        assert r.status_code in (302, 303), f"upload of {name!r} failed: {r.status_code}"


class Academy:
    """The training dashboard, used the way a learner uses it."""

    def __init__(self):
        self.s = requests.Session()

    def _token(self, lab_id: str) -> str:
        return csrf_from(self.s.get(f"{ACADEMY}/labs/{lab_id}", timeout=30).text)

    def reset(self, lab_id: str):
        r = self.s.post(f"{ACADEMY}/labs/{lab_id}/reset", data={"csrf_token": self._token(lab_id)},
                        allow_redirects=True, timeout=90)
        assert r.status_code == 200
        assert "Lab environment reset" in r.text, "academy reported an incomplete reset"

    def mode(self, lab_id: str, mode: str):
        r = self.s.post(f"{ACADEMY}/labs/{lab_id}/mode", data={"mode": mode, "csrf_token": self._token(lab_id)},
                        allow_redirects=True, timeout=30)
        assert r.status_code == 200
        assert self.status(lab_id)["mode"] == mode

    def status(self, lab_id: str) -> dict:
        r = self.s.get(f"{ACADEMY}/api/labs/{lab_id}/status", timeout=30)
        r.raise_for_status()
        return r.json()

    def fresh(self, lab_id: str, mode: str = "vulnerable"):
        self.mode(lab_id, mode)
        self.reset(lab_id)
        state = self.status(lab_id)
        assert state["agent_online"] and state["mode"] == mode and not state["agent_solved"]
        return state

    def wait_solved(self, lab_id: str, timeout: float = 30) -> dict:
        deadline = time.time() + timeout
        state = {}
        while time.time() < deadline:
            state = self.status(lab_id)
            if state["agent_solved"]:
                return state
            time.sleep(1)
        raise AssertionError(f"{lab_id} not solved within {timeout}s: {state}")

    def wait_operations(self, lab_id: str, at_least: int, timeout: float = 45) -> dict:
        deadline = time.time() + timeout
        state = {}
        while time.time() < deadline:
            state = self.status(lab_id)
            if (state.get("operations") or 0) >= at_least:
                return state
            time.sleep(1)
        raise AssertionError(f"{lab_id}: no new operation within {timeout}s: {state}")


GATEWAY = os.environ.get("GATEWAY_APP_URL", "http://gateway:8480").rstrip("/")
SOAP11 = "http://schemas.xmlsoap.org/soap/envelope/"
SOAP12 = "http://www.w3.org/2003/05/soap-envelope"
WSSE = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd"
WSU = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd"


class Api:
    """A NexaOps user's API key, used as a developer uses it: copied from My account, sent to the NexaOps port
    (the gateway) — REST and GraphQL with a Bearer header, SOAP with a WS-Security UsernameToken."""

    def __init__(self, nexaops: NexaOps):
        match = re.search(r'id="api-key">(nxo_live_[0-9a-f]{32})<', nexaops.get("/account").text)
        assert match, "no API key on the account page"
        self.key = match.group(1)
        self.username = nexaops.username
        self.s = requests.Session()

    def request(self, method: str, path: str, auth: bool = True, **kw):
        kw.setdefault("timeout", 60)
        headers = dict(kw.pop("headers", {}) or {})
        if auth:
            headers.setdefault("Authorization", f"Bearer {self.key}")
        return self.s.request(method, GATEWAY + path, headers=headers, **kw)

    def get(self, path: str, **kw):
        return self.request("GET", path, **kw)

    def post(self, path: str, **kw):
        return self.request("POST", path, **kw)

    def graphql(self, query: str, variables: dict | None = None, path: str = "/graphql", **kw):
        return self.post(path, json={"query": query, "variables": variables or {}}, **kw)

    def envelope(self, namespace: str, body: str, version: str = "1.1", created: str | None = None,
                 username: str | None = None, password: str | None = None) -> str:
        env = SOAP12 if version == "1.2" else SOAP11
        stamp = f"<wsu:Created>{created}</wsu:Created>" if created is not None else ""
        return (f'<soapenv:Envelope xmlns:soapenv="{env}" xmlns:t="{namespace}" xmlns:wsse="{WSSE}" '
                f'xmlns:wsu="{WSU}"><soapenv:Header><wsse:Security><wsse:UsernameToken>'
                f"<wsse:Username>{username or self.username}</wsse:Username>"
                f'<wsse:Password Type="PasswordText">{password or self.key}</wsse:Password>{stamp}'
                f"</wsse:UsernameToken></wsse:Security></soapenv:Header><soapenv:Body>{body}</soapenv:Body>"
                f"</soapenv:Envelope>")

    def soap(self, service: str, namespace: str, body: str, action: str = "", version: str = "1.1",
             raw: str | None = None, **kw):
        data = raw if raw is not None else self.envelope(namespace, body, version, **kw)
        if version == "1.2":
            headers = {"Content-Type": f'application/soap+xml; charset=utf-8; action="{action}"'}
        else:
            headers = {"Content-Type": "text/xml; charset=utf-8", "SOAPAction": f'"{action}"'}
        return self.request("POST", f"/soap/{service}", auth=False, data=data.encode(), headers=headers)


LABS = os.environ.get("LABS_DIR", "/opt/labs")


def run_solution(lab_id: str, *args: str, timeout: float = 290):
    """Run a lab's solution script (labs/<id>/solve.py) against the NexaOps port (the gateway), as a learner runs it
    from the walkthrough. Returns the finished process (returncode, stdout, stderr)."""
    import subprocess
    import sys

    return subprocess.run([sys.executable, f"{LABS}/{lab_id}/solve.py", "--url", GATEWAY, *args],
                          capture_output=True, text=True, timeout=timeout,
                          env={**os.environ, "LAB_ACCOUNT_PASSWORD": PASSWORD})


def secure_then_restore(academy, lab_id, replay, still_works=None, settle=None):
    """Replay a lab's exploit against its secure build (it must not solve the lab, and the feature must still
    work), then leave the lab reset in vulnerable mode."""
    academy.fresh(lab_id, "secure")
    try:
        before = academy.status(lab_id).get("operations") or 0
        replay()
        if settle:
            settle(before)
        state = academy.status(lab_id)
        assert not state["agent_solved"], f"{lab_id}: secure implementation was exploited: {state['evidence']}"
        if still_works:
            still_works()
    finally:
        academy.fresh(lab_id, "vulnerable")


@pytest.fixture(scope="session")
def operator() -> NexaOps:
    return NexaOps("marcus.chen")


@pytest.fixture(scope="session")
def admin() -> NexaOps:
    return NexaOps("dana.whitfield")


@pytest.fixture(scope="session")
def academy() -> Academy:
    return Academy()


@pytest.fixture(scope="session")
def api(operator) -> Api:
    return Api(operator)


@pytest.fixture(scope="session")
def admin_api(admin) -> Api:
    return Api(admin)
