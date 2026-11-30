from __future__ import annotations

import os
import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from nexaops.agents import AgentClient, AgentError  # noqa: E402
from nexaops.config import AGENTS  # noqa: E402

PASSWORD = "NexaOps!2026"


class FakeAgents(AgentClient):
    """Records agent calls and returns canned results."""

    def __init__(self, windows: bool = False):
        urls = {k: f"http://agent-{k}:8700" for k in AGENTS}
        if not windows:
            urls["win"] = ""
        super().__init__(urls, "test-key")
        self.calls: list[dict] = []
        self.responses: dict = {}
        self.errors: dict = {}

    def call(self, agent, operation, params, *, user, trigger="interactive", timeout=None):
        self.calls.append({"agent": agent, "operation": operation, "params": params, "user": user, "trigger": trigger})
        if not self.urls.get(agent):
            raise AgentError("not available", "unavailable")
        err = self.errors.get((agent, operation))
        if err is not None:
            raise err
        res = self.responses.get((agent, operation))
        if callable(res):
            return res(params)
        if res is not None:
            return dict(res)
        return DEFAULTS.get((agent, operation), {})

    def last(self, operation=None):
        calls = [c for c in self.calls if operation is None or c["operation"] == operation]
        return calls[-1] if calls else None


DEFAULTS = {
    ("diag", "diagnostics.run"): {"output": "PING ok", "exit_code": 0, "duration_ms": 2001, "timed_out": False, "probe": "diag-probe-01"},
    ("edge", "diagnostics.run"): {"output": "PING ok (edge)", "exit_code": 0, "duration_ms": 2101, "timed_out": False, "probe": "edge-gw-probe-01"},
    ("win", "diagnostics.run"): {"output": "Pinging ...", "exit_code": 0, "duration_ms": 3001, "timed_out": False, "probe": "win-probe-01"},
    ("dns", "dns.lookup"): {"output": "Name: ldap-01.nexaops.internal\nAddress: 172.30.40.9", "exit_code": 0, "duration_ms": 12, "resolver": "127.0.0.11"},
    ("monitor", "availability.check"): {"reachable": True, "latency_ms": 3, "checked_at": "2026-11-30 10:00:00"},
    ("report", "reports.generate"): {"filename": "RPT-20261130-0042.txt", "size": 2048, "generated_at": "2026-11-30T10:00:00Z"},
    ("report", "reports.list"): {"files": [{"filename": "RPT-20261130-0042.txt", "size": 2048, "modified": "2026-11-30T10:00:00Z"}]},
    ("report", "reports.download"): {"filename": "RPT-20261130-0042.txt", "content_b64": "UkVQT1JUCg==", "size": 7},
    ("media", "media.process"): {"output_filename": "banner_thumb.png", "output_b64": "iVBORw0KGgo=", "details": "ok", "exit_code": 0},
    ("convert", "convert.run"): {"output_filename": "out.zip", "output_b64": "UEsDBA==", "size": 4, "log": "", "exit_code": 0},
    ("backup", "backup.run"): {"archive_name": "operations-20261130-101500.tar.gz", "size": 900, "file_count": 4, "log": "", "exit_code": 0},
    ("backup", "backup.list"): {"archives": [{"archive_name": "operations-20261130-101500.tar.gz", "size": 900, "created": "2026-11-30T10:15:00Z"}]},
    ("backup", "backup.download"): {"archive_name": "operations-20261130-101500.tar.gz", "content_b64": "H4sI", "size": 3},
    ("jobs", "audit.run"): {"status": "succeeded", "probes": 6, "reachable": 6, "duration_ms": 3000, "summary": "6 of 6 endpoints reachable"},
    ("maint", "maintenance.run"): {"status": "completed", "message": "Log rotation completed for nginx.", "duration_ms": 120},
    ("logsearch", "logs.search"): {"output": "12:application.log: error connecting", "exit_code": 0, "matches": 1},
}


def _digest(params):
    return {"results": [{"rule_id": r["id"], "matches": 3, "status": "ok"} for r in params["rules"]], "duration_ms": 40}


@pytest.fixture()
def app(tmp_path, monkeypatch):
    monkeypatch.setenv("NEXAOPS_PREVIEW", "1")
    monkeypatch.setenv("DATABASE_PATH", str(tmp_path / "nexaops.db"))
    monkeypatch.setenv("LIBRARY_DIR", str(tmp_path / "library"))
    monkeypatch.setenv("LAB_CONTROL_TOKEN", "control-token")
    monkeypatch.setenv("LAB_ACCOUNT_PASSWORD", PASSWORD)
    monkeypatch.delenv("WEB_SECRET_KEY", raising=False)
    from nexaops import create_app

    application = create_app({"TESTING": True})
    fake = FakeAgents()
    fake.responses[("logproc", "digest.run")] = _digest
    application.extensions["agents"] = fake
    return application


@pytest.fixture()
def agents(app):
    return app.extensions["agents"]


def csrf_from(html: str) -> str:
    m = re.search(r'name="csrf-token" content="([^"]+)"', html) or re.search(r'name="csrf_token" value="([^"]+)"', html)
    assert m, "csrf token not found"
    return m.group(1)


class Session:
    def __init__(self, client):
        self.client = client
        self.token = None

    def login(self, username="dana.whitfield", password=PASSWORD):
        page = self.client.get("/login")
        token = csrf_from(page.text)
        resp = self.client.post("/login", data={"username": username, "password": password, "csrf_token": token})
        self.refresh()
        return resp

    def refresh(self):
        page = self.client.get("/account")
        if page.status_code == 200:
            self.token = csrf_from(page.text)

    def post(self, url, data=None, **kw):
        data = dict(data or {})
        data.setdefault("csrf_token", self.token)
        return self.client.post(url, data=data, **kw)

    def get(self, url, **kw):
        return self.client.get(url, **kw)


@pytest.fixture()
def admin(app):
    s = Session(app.test_client())
    s.login("dana.whitfield")
    return s


@pytest.fixture()
def operator(app):
    s = Session(app.test_client())
    s.login("marcus.chen")
    return s


@pytest.fixture()
def viewer(app):
    from werkzeug.security import generate_password_hash

    with app.app_context():
        from nexaops.db import execute

        execute("UPDATE users SET password_hash = ? WHERE username = 'liam.oconnor'", (generate_password_hash(PASSWORD),))
    s = Session(app.test_client())
    s.login("liam.oconnor")
    return s
