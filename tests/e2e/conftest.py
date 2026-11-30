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


@pytest.fixture(scope="session")
def operator() -> NexaOps:
    return NexaOps("marcus.chen")


@pytest.fixture(scope="session")
def admin() -> NexaOps:
    return NexaOps("dana.whitfield")


@pytest.fixture(scope="session")
def academy() -> Academy:
    return Academy()
