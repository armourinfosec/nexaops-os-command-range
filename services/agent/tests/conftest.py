"""Shared fixtures for the agent regression tests.

These tests execute real shells and utilities, so they only run inside the
agent images (never on a developer's host):

    docker run --rm --user 10001 --read-only --tmpfs /tmp --cap-drop ALL \
        --security-opt no-new-privileges --network <isolated test network> \
        nexaops-osci-lab/agent-debian:1.0 pytest -q -p no:cacheprovider /opt/nexaops/tests
"""
from __future__ import annotations

import base64
import os
import socket
import threading
from pathlib import Path

import pytest

from nexaops_agent.core import Agent
from nexaops_agent.errors import UserError

IS_ALPINE = os.path.realpath("/bin/sh").endswith("busybox")
IN_IMAGE = os.path.isdir("/usr/lib/lab-audit/bin")

if not IN_IMAGE:  # pragma: no cover - safety net for accidental host runs
    pytest.exit("agent tests run only inside the agent images (audit wrappers missing)", returncode=2)

debian_only = pytest.mark.skipif(IS_ALPINE, reason="Debian worker image only")
alpine_only = pytest.mark.skipif(not IS_ALPINE, reason="Alpine (BusyBox) worker image only")
FLEET_HOST = os.environ.get("FLEET_HOST", "")
needs_fleet = pytest.mark.skipif(not FLEET_HOST, reason="FLEET_HOST not set")


@pytest.fixture
def make_agent(tmp_path):
    def factory(module: str) -> Agent:
        return Agent(module, workspace=tmp_path / "ws", name="test-agent")
    return factory


def run(agent: Agent, operation: str, params: dict, trigger: str = "interactive", user: str = "marcus.chen"):
    return agent.run_op(operation, params, {"user": user, "trigger": trigger, "request_id": "test"})


def rejected(agent: Agent, operation: str, params: dict, **kw) -> str:
    with pytest.raises(UserError) as info:
        run(agent, operation, params, **kw)
    return info.value.message


def audit_commands(agent: Agent) -> list[str]:
    from nexaops_agent.audit import read_audit
    return [e.command for e in read_audit(agent.audit_path)]


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


@pytest.fixture
def listener():
    """A TCP port on 127.0.0.1 that accepts connections."""
    server = socket.socket()
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("127.0.0.1", 0))
    server.listen(16)
    stop = threading.Event()

    def accept():
        server.settimeout(0.2)
        while not stop.is_set():
            try:
                conn, _ = server.accept()
                conn.close()
            except OSError:
                continue

    thread = threading.Thread(target=accept, daemon=True)
    thread.start()
    yield server.getsockname()[1]
    stop.set()
    thread.join(1)
    server.close()


def closed_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


__all__ = ["run", "rejected", "audit_commands", "b64", "closed_port", "debian_only", "alpine_only",
           "needs_fleet", "FLEET_HOST", "IS_ALPINE", "Path"]
