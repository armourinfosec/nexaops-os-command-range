"""Framework tests: sandbox limits, audit wrappers, state, HTTP API."""
import time

import pytest

from conftest import audit_commands, run
from nexaops_agent import sandbox
from nexaops_agent.core import OpContext


def _ctx(agent):
    return OpContext(agent, "req-test-1", "tester", "interactive")


def test_shell_timeout_kills_process_group(make_agent):
    ctx = _ctx(make_agent("diagnostics_core"))
    started = time.monotonic()
    res = ctx.shell("sleep 30 & sleep 30", timeout=1)
    assert res.timed_out
    assert time.monotonic() - started < 4


def test_background_jobs_do_not_outlive_the_command(make_agent):
    agent = make_agent("diagnostics_core")
    ctx = _ctx(agent)
    marker = agent.workspace / "late-marker"
    res = ctx.shell(f"(sleep 1; touch {marker}) & echo started", timeout=5)
    assert "started" in res.stdout
    time.sleep(1.6)
    assert not marker.exists()


def test_output_is_capped(make_agent):
    ctx = _ctx(make_agent("diagnostics_core"))
    res = ctx.shell("head -c 300000 /dev/zero | tr '\\0' a", timeout=5)
    assert len(res.stdout) <= sandbox.OUTPUT_CAP + 64
    assert "[output truncated]" in res.stdout


def test_file_size_limit(make_agent):
    agent = make_agent("diagnostics_core")
    ctx = _ctx(agent)
    res = ctx.shell("head -c 6000000 /dev/zero > big.bin", timeout=5)
    assert res.returncode != 0
    assert (agent.workspace / "big.bin").stat().st_size <= sandbox.FSIZE_LIMIT


def test_minimal_environment(make_agent):
    ctx = _ctx(make_agent("diagnostics_core"))
    res = ctx.run(["env"], timeout=5)
    names = {line.split("=", 1)[0] for line in res.stdout.splitlines()}
    assert names <= {"PATH", "HOME", "LANG", "LC_ALL", "TMPDIR", "LAB_AUDIT_LOG", "LAB_AUDIT_CTX", "PWD", "SHLVL", "_"}
    assert "AGENT_API_KEY" not in names and "LAB_CONTROL_TOKEN" not in names


def test_audit_wrapper_records_request_context(make_agent):
    agent = make_agent("diagnostics_core")
    ctx = _ctx(agent)
    res = ctx.shell("whoami; id -u; uname -m; hostname >/dev/null; sleep 0", timeout=5)
    assert res.returncode == 0
    from nexaops_agent.audit import read_audit
    entries = [e for e in read_audit(agent.audit_path) if e.ctx == "req-test-1"]
    assert [e.command for e in entries] == ["whoami", "id", "uname", "hostname", "sleep"]
    assert entries[1].argv == ["-u"]


def test_runs_unprivileged():
    import os
    assert os.getuid() == 10001


def test_reset_rotates_secrets_and_wipes_workspace(make_agent):
    agent = make_agent("dns_lookup")
    first = agent.state["secrets"]["resolver_key"]
    (agent.workspace / "leftover.txt").write_text("x")
    status = agent.reset()
    assert agent.state["secrets"]["resolver_key"] != first
    assert not (agent.workspace / "leftover.txt").exists()
    assert status["solved"] is False and status["operations"] == 0


def test_mode_switch_keeps_across_reset(make_agent):
    agent = make_agent("diagnostics_core")
    assert agent.status()["mode"] == "vulnerable"
    agent.set_mode("secure")
    assert agent.reset()["mode"] == "secure"
    with pytest.raises(Exception):
        agent.set_mode("bogus")


def test_secure_mode_evidence_never_counts(make_agent):
    agent = make_agent("diagnostics_core")
    agent.set_mode("secure")
    # Secure mode rejects the payload; even a direct whoami in a secure record must not count.
    with pytest.raises(Exception):
        run(agent, "diagnostics.run", {"tool": "ping", "target": "127.0.0.1; whoami", "count": 1})
    assert agent.status()["solved"] is False
    assert "whoami" not in audit_commands(agent)


def test_http_api(make_agent, monkeypatch):
    monkeypatch.setenv("AGENT_API_KEY", "agent-key")
    monkeypatch.setenv("LAB_CONTROL_TOKEN", "control-token")
    from nexaops_agent.server import create_app

    agent = make_agent("diagnostics_core")
    client = create_app(agent).test_client()
    assert client.get("/healthz").json["ok"] is True

    body = {"params": {"tool": "ping", "target": "127.0.0.1", "count": 1},
            "context": {"user": "marcus.chen", "trigger": "interactive", "request_id": "abc"}}
    assert client.post("/v1/ops/diagnostics.run", json=body).status_code == 401
    assert client.post("/v1/ops/diagnostics.run", json=body,
                       headers={"X-NexaOps-Agent-Key": "wrong"}).status_code == 401
    ok = client.post("/v1/ops/diagnostics.run", json=body, headers={"X-NexaOps-Agent-Key": "agent-key"})
    assert ok.status_code == 200 and ok.json["ok"] is True
    assert set(ok.json["result"]) == {"output", "exit_code", "duration_ms", "timed_out", "probe"}

    bad = client.post("/v1/ops/diagnostics.run", headers={"X-NexaOps-Agent-Key": "agent-key"},
                      json={"params": {"tool": "ping", "target": "127.0.0.1", "count": 9}})
    assert bad.status_code == 400 and bad.json == {"ok": False, "error": "Packet count must be between 1 and 5."}
    assert client.post("/v1/ops/nope.run", json=body, headers={"X-NexaOps-Agent-Key": "agent-key"}).status_code == 404

    assert client.get("/v1/control/status").status_code == 401
    control = {"X-Lab-Control-Token": "control-token"}
    status = client.get("/v1/control/status", headers=control).json
    assert set(status) == {"lab_id", "agent", "mode", "solved", "solved_at", "evidence", "last_reset_at", "operations"}
    assert status["lab_id"] == "basic-diagnostics-separators" and status["operations"] == 2
    assert client.post("/v1/control/mode", json={"mode": "secure"}, headers=control).json["mode"] == "secure"
    assert client.post("/v1/control/mode", json={"mode": "x"}, headers=control).status_code == 400
    assert client.post("/v1/control/reset", headers=control).json["operations"] == 0
    info = client.get("/v1/control/info", headers=control).json
    for key in ("agent", "lab_id", "os", "shell", "user", "uid", "gid", "read_only_root", "cap_eff",
                "no_new_privs", "pids_max", "memory_max", "cpu_max", "internet_reachable",
                "host_reachable", "workspace"):
        assert key in info
    assert info["uid"] == 10001
