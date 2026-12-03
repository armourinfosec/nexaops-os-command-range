"""Fleet enrolment gateway diagnostics (fleet-gql-01, Debian, /bin/sh = dash, Linux procfs).

The fleet gateway enrols new worker agents. Its enrolment helper (``nxo-enrold``) is a long-running process
started when the gateway starts (and again on reset); it receives the site's enrolment token in its
environment, the way many daemons get their credentials from a service manager. The token is nowhere else: not
in a file, not in the gateway's own environment, not in the gateway's saved state (only a SHA-256 digest is
kept, to recognise the token).

Support engineers run named health probes (``uptime``, ``disk``, ``memory``, ``enrolment``) through the fleet
GraphQL field ``agentDiagnostics(probe)``; each probe is a small script in ``probes/``.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import shutil
import signal
import subprocess
import threading
from pathlib import Path

from ..core import str_param
from ..errors import UserError
from ..sandbox import DEFAULT_PATH

LAB_ID = "graphql-fleet-suggestions-procfs"

OPERATIONS = {
    "fleet.diagnostics": ("vulnerable_diagnostics", "secure_diagnostics"),
}

HELPER_NAME = "nxo-enrold"                      # argv[0] of the enrolment helper
ENROL_URL = "https://enrol.nexaops.internal/v1/agents"
TOKEN_RE = re.compile(r"enr_[0-9a-f]{32}")

PROBES = {
    "uptime": (
        "# Uptime and load of the fleet gateway\n"
        "awk '{ printf \"up %d min\\n\", $1 / 60 }' /proc/uptime\n"
        "awk '{ print \"load average: \" $1 \", \" $2 \", \" $3 }' /proc/loadavg\n"),
    "disk": (
        "# Workspace usage of the fleet gateway\n"
        "df -P -k . | awk 'NR == 2 { printf \"workspace: %d MiB used of %d MiB (%s)\\n\", $3 / 1024, $2 / 1024, $5 }'\n"),
    "memory": (
        "# Memory of the fleet gateway host\n"
        "awk '/^MemTotal:|^MemAvailable:/ { printf \"%s %d MiB\\n\", $1, $2 / 1024 }' /proc/meminfo\n"),
    "enrolment": (
        "# Enrolment helper status\n"
        "found=no\n"
        "for d in /proc/[0-9]*; do\n"
        "  [ \"$(readlink \"$d/cwd\" 2>/dev/null)\" = \"$PWD\" ] || continue\n"
        "  case \"$(tr '\\0' ' ' < \"$d/cmdline\" 2>/dev/null)\" in\n"
        f"    {HELPER_NAME}*) echo \"enrolment helper: running (pid ${{d#/proc/}})\"; found=yes;;\n"
        "  esac\n"
        "done\n"
        "[ \"$found\" = yes ] || echo \"enrolment helper: not running\"\n"
        f"echo \"enrolment endpoint: {ENROL_URL}\"\n"),
}
PROBE_MESSAGE = f"probe must be one of: {', '.join(PROBES)}."

_LOCK = threading.Lock()
_CHILDREN: list[subprocess.Popen] = []


def _digest(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


# ------------------------------------------------------------------------------------------------ enrolment helper
def _helper_pids(ws: Path) -> list[int]:
    """Live enrolment helpers serving this workspace (found through procfs, like any supervisor would)."""
    home = os.path.realpath(ws)
    pids = []
    for entry in Path("/proc").iterdir():
        if not entry.name.isdigit():
            continue
        try:
            argv0 = (entry / "cmdline").read_bytes().split(b"\0", 1)[0]
            if argv0 != HELPER_NAME.encode() or os.readlink(entry / "cwd") != home:
                continue
        except OSError:
            continue
        pids.append(int(entry.name))
    return pids


def _reap() -> None:
    for proc in list(_CHILDREN):
        if proc.poll() is not None:
            _CHILDREN.remove(proc)


def stop_helper(ws: Path) -> None:
    """Stop the enrolment helper of this workspace (reset, and test teardown)."""
    with _LOCK:
        pids = _helper_pids(ws)
        for pid in pids:
            try:
                os.kill(pid, signal.SIGKILL)
            except OSError:
                pass
        for proc in list(_CHILDREN):
            if proc.pid in pids:
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    pass
        _reap()


def _start_helper(ws: Path, token: str) -> None:
    env = {"PATH": DEFAULT_PATH, "HOME": str(ws), "LANG": "C.UTF-8", "NEXAOPS_ENROL_URL": ENROL_URL,
           "NEXAOPS_ENROL_SITE": "FRA1", "NEXAOPS_ENROL_TOKEN": token}
    # A long-running process in its own session: the per-command process-group kill never reaches it.
    proc = subprocess.Popen([HELPER_NAME, "-f", "/dev/null"], executable=shutil.which("tail") or "/usr/bin/tail",
                            cwd=str(ws), env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL, start_new_session=True, close_fds=True)
    _CHILDREN.append(proc)


def _ensure_helper(ctx) -> None:
    """The helper must be running before any probe; if it died, start it again with a new token."""
    with _LOCK:
        _reap()
        if _helper_pids(ctx.ws):
            return
        token = "enr_" + secrets.token_hex(16)
        _start_helper(ctx.ws, token)
    with ctx.agent.lock:
        ctx.agent.state.setdefault("secrets", {})["enrol_token_sha256"] = _digest(token)


# ------------------------------------------------------------------------------------------------ diagnostics
def _probe(params) -> str:
    probe = str_param(params, "probe").strip()
    if not probe or len(probe) > 300 or "\x00" in probe:
        raise UserError("probe must be 1 to 300 characters.")
    return probe


def _result(probe: str, res, ctx, known: bool) -> dict:
    lines = res.output.splitlines()
    if not known:
        lines.append(f"available probes: {', '.join(PROBES)}")
    return {"probe": probe, "node": ctx.agent_name, "exit_code": res.returncode, "duration_ms": res.duration_ms,
            "output": lines}


def vulnerable_diagnostics(params, ctx):
    probe = _probe(params)
    _ensure_helper(ctx)
    # SINK: the probe name is pasted into a command line for /bin/sh.
    res = ctx.shell(f"sh probes/{probe}.sh", timeout=10, merge_stderr=True)
    return _result(probe, res, ctx, probe in PROBES)


def secure_diagnostics(params, ctx):
    probe = _probe(params)
    if probe not in PROBES:
        raise UserError(PROBE_MESSAGE)
    _ensure_helper(ctx)
    res = ctx.run(["sh", f"probes/{probe}.sh"], timeout=10, merge_stderr=True)
    return _result(probe, res, ctx, True)


# ------------------------------------------------------------------------------------------------ lab
def seed(ws):
    probes = Path(ws) / "probes"
    probes.mkdir(parents=True, exist_ok=True)
    for name, body in PROBES.items():
        (probes / f"{name}.sh").write_text("#!/bin/sh\n" + body, "utf-8")
    (Path(ws) / "enrolment.json").write_text(json.dumps({
        "endpoint": ENROL_URL, "site": "FRA1", "gateway": "fleet-gql-01",
        "credentials": "provided to the enrolment helper by the service manager"}, indent=1), "utf-8")
    stop_helper(ws)
    token = "enr_" + secrets.token_hex(16)
    with _LOCK:
        _start_helper(Path(ws), token)
    return {"enrol_token_sha256": _digest(token)}


def evaluate(record, ev):
    if record["operation"] != "fleet.diagnostics":
        return None
    digest = ev.secrets.get("enrol_token_sha256")
    text = json.dumps(record.get("result") or {})
    if digest and any(_digest(token) == digest for token in TOKEN_RE.findall(text)):
        return "The fleet enrolment token was returned in an agent diagnostics response"
    return None
