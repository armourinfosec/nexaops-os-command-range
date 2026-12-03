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

IS_WINDOWS = os.name == "nt"
IS_ALPINE = not IS_WINDOWS and os.path.realpath("/bin/sh").endswith("busybox")
# Linux images carry the audit wrappers; the Windows agent image (Dockerfile.windows) is win-probe-01.
IN_IMAGE = os.path.isdir("/usr/lib/lab-audit/bin") or (IS_WINDOWS and os.environ.get("AGENT_NAME") == "win-probe-01")

if not IN_IMAGE:  # pragma: no cover - safety net for accidental host runs
    pytest.exit("agent tests run only inside the agent images (audit wrappers missing)", returncode=2)

debian_only = pytest.mark.skipif(IS_ALPINE or IS_WINDOWS, reason="Debian worker image only")
alpine_only = pytest.mark.skipif(not IS_ALPINE, reason="Alpine (BusyBox) worker image only")

# ---------------------------------------------------------------- platform selection (not skipping)
# A test marked with a platform marker only exists on that platform: on any other host it is deselected
# at collection time and named in the terminal summary as a PLATFORM-DESELECTED line, which
# tools/suite_totals.py lists separately instead of counting it as skipped.
PLATFORM_MARKERS = {
    "windows": (
        IS_WINDOWS,
        "needs a Windows container (real cmd.exe on a Windows kernel); Linux hosts cannot run Windows containers",
        "on Windows Server 2022 with Docker in Windows-containers mode: docker build -f "
        "services/agent/Dockerfile.windows -t nexaops-osci-lab/agent-windows:1.0 . ; docker run --rm "
        "--isolation=hyperv nexaops-osci-lab/agent-windows:1.0 python -m pytest -q -rs -p no:cacheprovider "
        "C:\\nexaops\\tests\\{file} (see docs/installation.md)",
    ),
}
_PLATFORM_DESELECTED = pytest.StashKey[list]()


def pytest_configure(config):
    config.addinivalue_line("markers", "windows: runs only on a Windows container host; deselected elsewhere")
    config.stash[_PLATFORM_DESELECTED] = []


def pytest_collection_modifyitems(config, items):
    keep, deselected = [], []
    for item in items:
        platform = next((name for name in PLATFORM_MARKERS if item.get_closest_marker(name)), None)
        if platform and not PLATFORM_MARKERS[platform][0]:
            deselected.append(item)
            _, reason, how = PLATFORM_MARKERS[platform]
            config.stash[_PLATFORM_DESELECTED].append(
                (f"services/agent/tests/{item.path.name}::{item.name}", reason, how.format(file=item.path.name)))
        else:
            keep.append(item)
    if deselected:
        config.hook.pytest_deselected(items=deselected)
        items[:] = keep


def pytest_terminal_summary(terminalreporter, exitstatus, config):
    for name, reason, how in config.stash.get(_PLATFORM_DESELECTED, []):
        terminalreporter.write_line(f"PLATFORM-DESELECTED {name} | {reason} | to run it: {how}")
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
           "needs_fleet", "FLEET_HOST", "IS_ALPINE", "IS_WINDOWS", "Path"]
