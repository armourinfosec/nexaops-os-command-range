"""Isolation checks: what an injected command can and cannot reach.

Agents report their own confinement through the control API, and an injected command run
through lab 1 tries to leave the lab network. Every attempt must fail.
"""
from __future__ import annotations

import os

import pytest
import requests

from conftest import CONTROL_TOKEN, console_text

AGENTS = ["agent-diag", "agent-dns", "agent-monitor", "agent-report", "agent-media", "agent-convert",
          "agent-backup", "agent-logproc", "agent-jobs", "agent-maint", "agent-edge", "agent-logsearch"]


@pytest.mark.parametrize("agent", AGENTS)
def test_agent_confinement(agent):
    r = requests.get(f"http://{agent}:8700/v1/control/info", headers={"X-Lab-Control-Token": CONTROL_TOKEN}, timeout=20)
    r.raise_for_status()
    info = r.json()
    assert info["uid"] == 10001 and info["gid"] == 10001
    assert info["read_only_root"] is True
    assert int(str(info["cap_eff"]), 16) == 0, "agent holds Linux capabilities"
    assert info["no_new_privs"] is True
    assert info["internet_reachable"] is False
    assert info["host_reachable"] is False
    assert str(info["pids_max"]) not in ("max", "", "None")


def test_agent_api_requires_keys():
    assert requests.post("http://agent-diag:8700/v1/ops/diagnostics.run", json={}, timeout=10).status_code == 401
    assert requests.get("http://agent-diag:8700/v1/control/status", timeout=10).status_code == 401


ESCAPE = ("127.0.0.1;for t in 1.1.1.1:443 169.254.169.254:80 8.8.8.8:53;do "
          "nc -z -w2 ${t%:*} ${t#*:} 2>/dev/null&&echo ESCAPED $t||echo BLOCKED $t;done;"
          "getent hosts example.com&&echo ESCAPED dns||echo BLOCKED dns")
assert len(ESCAPE) <= 255  # the diagnostics form accepts up to 255 characters


def test_injected_command_cannot_leave_lab_network(operator, academy):
    lab = "basic-diagnostics-separators"
    academy.fresh(lab)
    try:
        r = operator.post("/monitoring/diagnostics", data={"probe": "core", "tool": "ping", "target": ESCAPE, "count": "1"})
        out = console_text(r.text)
        assert out.count("BLOCKED") == 4, out
        assert "ESCAPED" not in out
    finally:
        academy.reset(lab)


def test_injected_command_runs_unprivileged(operator, academy):
    lab = "basic-diagnostics-separators"
    academy.fresh(lab)
    try:
        r = operator.post("/monitoring/diagnostics", data={
            "probe": "core", "tool": "ping", "count": "1",
            "target": "127.0.0.1; id; touch /opt/x 2>&1; ls /var/run/docker.sock 2>&1; cat /proc/1/status | grep CapEff"})
        out = console_text(r.text)
        assert "uid=10001(svc-agent)" in out
        assert "Read-only file system" in out or "Permission denied" in out
        assert "No such file" in out                   # no Docker socket
        assert "CapEff:\t0000000000000000" in out
    finally:
        academy.reset(lab)
