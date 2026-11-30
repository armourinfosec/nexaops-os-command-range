from __future__ import annotations

import io
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from nexaops import scheduler
from nexaops.agents import AgentClient, AgentError


def _queue(app, job_id, who="dana.whitfield"):
    with app.app_context():
        from nexaops.db import execute, utcnow

        return execute("INSERT INTO job_runs (job_id, queued_at, status, triggered_by) VALUES (?,?,?,?)",
                       (job_id, utcnow(), "queued", who))


def _run(app, run_id):
    with app.app_context():
        from nexaops.db import query

        return query("SELECT * FROM job_runs WHERE id = ?", (run_id,), one=True)


def test_port_audit_run_uses_scheduler_trigger(app, agents):
    rid = _queue(app, 1)
    with app.app_context():
        assert scheduler.tick(agents) >= 1
    call = agents.last("audit.run")
    assert call["agent"] == "jobs" and call["trigger"] == "scheduler" and call["user"] == "dana.whitfield"
    assert call["params"]["targets"] == ["web-01.nexaops.internal", "web-02.nexaops.internal", "vpn-01.nexaops.internal"]
    assert call["params"]["ports"] == [22, 443] and call["params"]["job_id"] == 1 and call["params"]["run_id"] == rid
    run = _run(app, rid)
    assert run["status"] == "succeeded" and run["summary"] == "6 of 6 endpoints reachable"


def test_port_audit_failed_status(app, agents):
    agents.responses[("jobs", "audit.run")] = {"status": "failed", "probes": 2, "reachable": 1, "duration_ms": 900,
                                               "summary": "1 of 2 endpoints reachable"}
    rid = _queue(app, 1)
    with app.app_context():
        scheduler.tick(agents)
    assert _run(app, rid)["status"] == "failed"


def test_log_digest_run(app, operator, agents):
    operator.post("/logs/digests/run")
    with app.app_context():
        scheduler.tick(agents)
        from nexaops.db import query

        digest = query("SELECT * FROM digest_runs ORDER BY id DESC LIMIT 1", one=True)
    call = agents.last("digest.run")
    assert call["trigger"] == "scheduler" and call["user"] == "marcus.chen"
    assert call["params"]["digest_id"] == digest["id"]
    assert [r["id"] for r in call["params"]["rules"]] == [1, 2, 3, 4]
    assert set(call["params"]["rules"][0]) == {"id", "name", "source", "pattern"}
    assert digest["status"] == "succeeded" and len(json.loads(digest["results_json"])) == 4
    assert "Digest #" in operator.get(f"/logs/digests/runs/{digest['id']}").text


def test_backup_and_poll_jobs(app, agents):
    rb = _queue(app, 3)
    rp = _queue(app, 4)
    with app.app_context():
        scheduler.tick(agents)
    assert _run(app, rb)["status"] == "succeeded"
    assert agents.last("backup.run")["trigger"] == "scheduler"
    run = _run(app, rp)
    assert run["status"] == "succeeded" and run["summary"] == "24 of 24 hosts reachable"
    polls = [c for c in agents.calls if c["operation"] == "availability.check"]
    assert len(polls) == 24 and all(c["trigger"] == "scheduler" for c in polls)


def test_agent_error_marks_run_failed(app, agents):
    agents.errors[("jobs", "audit.run")] = AgentError("The job runner is currently unavailable.", "unavailable")
    rid = _queue(app, 1)
    with app.app_context():
        scheduler.tick(agents)
    run = _run(app, rid)
    assert run["status"] == "failed" and "unavailable" in run["summary"]


def test_due_jobs_are_enqueued(app, agents):
    with app.app_context():
        from nexaops.db import execute

        execute("UPDATE scheduled_jobs SET next_run_at = '2000-01-01 00:00:00' WHERE id = 1")
        scheduler.tick(agents)
        from nexaops.db import query

        run = query("SELECT * FROM job_runs WHERE job_id = 1 ORDER BY id DESC LIMIT 1", one=True)
        job = query("SELECT next_run_at FROM scheduled_jobs WHERE id = 1", one=True)
    assert run["triggered_by"] == "schedule" and run["status"] == "succeeded"
    assert job["next_run_at"] > "2001"
    assert agents.last("audit.run")["user"] == "scheduler"


def test_fixtures_restore(app, operator):
    c = app.test_client()
    assert c.post("/internal/fixtures/restore", json={"datasets": ["library"]}).status_code == 401
    operator.post("/files/upload", {"folder": "Operations", "file": (io.BytesIO(b"x"), "--checkpoint=1")},
                  content_type="multipart/form-data")
    operator.post("/logs/digests", {"name": "Temp", "source": "auth", "pattern": "x", "severity": "low"})
    operator.post("/logs/digests/run")
    headers = {"X-Lab-Control-Token": "control-token"}
    resp = c.post("/internal/fixtures/restore", json={"datasets": ["library", "digest_rules", "jobs", "users"]},
                  headers=headers)
    assert resp.status_code == 200 and resp.json["restored"] == ["library", "digest_rules", "jobs", "users"]
    with app.app_context():
        from nexaops.db import query

        assert not query("SELECT 1 FROM documents WHERE name = '--checkpoint=1'", one=True)
        assert query("SELECT COUNT(*) AS n FROM documents", one=True)["n"] == 16
        assert not query("SELECT 1 FROM log_digest_rules WHERE name = 'Temp'", one=True)
        assert not query("SELECT 1 FROM job_runs WHERE status = 'queued'", one=True)
        assert query("SELECT backup_set_id FROM scheduled_jobs WHERE id = 3", one=True)["backup_set_id"] == 1
    import os

    assert len(os.listdir(app.config["LIBRARY_DIR"])) == 16
    # seeded accounts still work after a users restore
    from conftest import Session

    assert Session(app.test_client()).login("marcus.chen").status_code == 302
    bad = c.post("/internal/fixtures/restore", json={"datasets": ["nope"]}, headers=headers)
    assert bad.status_code == 400


def test_fixtures_restore_all_datasets(app):
    from nexaops.fixtures import DATASETS

    resp = app.test_client().post("/internal/fixtures/restore", json={"datasets": sorted(DATASETS)},
                                  headers={"X-Lab-Control-Token": "control-token"})
    assert resp.status_code == 200


# ---------------------------------------------------------------- real HTTP client

class _Handler(BaseHTTPRequestHandler):
    seen: list = []

    def do_POST(self):  # noqa: N802
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        _Handler.seen.append({"path": self.path, "key": self.headers.get("X-NexaOps-Agent-Key"), "body": body})
        if body["params"].get("reject"):
            payload, code = {"ok": False, "error": "Target contains invalid characters."}, 400
        elif body["params"].get("boom"):
            payload, code = {"ok": False, "error": "x"}, 500
        else:
            payload, code = {"ok": True, "result": {"echo": body["params"]}}, 200
        data = json.dumps(payload).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *a):
        pass


@pytest.fixture()
def http_agent():
    srv = HTTPServer(("127.0.0.1", 0), _Handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


def test_agent_client_contract(http_agent):
    client = AgentClient({"diag": http_agent, "dns": "http://127.0.0.1:1"}, "secret-key", timeout=5)
    res = client.call("diag", "diagnostics.run", {"target": "x"}, user="marcus.chen")
    assert res == {"echo": {"target": "x"}}
    seen = _Handler.seen[-1]
    assert seen["path"] == "/v1/ops/diagnostics.run" and seen["key"] == "secret-key"
    assert seen["body"]["context"]["user"] == "marcus.chen" and seen["body"]["context"]["trigger"] == "interactive"
    assert len(seen["body"]["context"]["request_id"]) == 32
    with pytest.raises(AgentError) as e:
        client.call("diag", "diagnostics.run", {"reject": True}, user="u")
    assert e.value.kind == "rejected" and e.value.message == "Target contains invalid characters."
    with pytest.raises(AgentError) as e:
        client.call("diag", "diagnostics.run", {"boom": True}, user="u")
    assert e.value.kind == "error"
    with pytest.raises(AgentError) as e:
        client.call("dns", "dns.lookup", {}, user="u")
    assert e.value.kind == "unavailable"
    with pytest.raises(AgentError) as e:
        client.call("win", "diagnostics.run", {}, user="u")
    assert e.value.kind == "unavailable"
