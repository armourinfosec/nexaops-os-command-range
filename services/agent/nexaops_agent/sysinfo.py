"""Isolation self-report for the training dashboard (``GET /v1/control/info``)."""
from __future__ import annotations

import os
import platform
import socket
from pathlib import Path


def _read(path: str) -> str | None:
    try:
        return Path(path).read_text().strip()
    except OSError:
        return None


def _proc_status_field(name: str) -> str | None:
    status = _read("/proc/self/status") or ""
    for line in status.splitlines():
        if line.startswith(name + ":"):
            return line.split(":", 1)[1].strip()
    return None


def _default_route() -> bool:
    table = _read("/proc/net/route") or ""
    for line in table.splitlines()[1:]:
        fields = line.split()
        if len(fields) > 2 and fields[1] == "00000000":
            return True
    return bool([l for l in (_read("/proc/net/ipv6_route") or "").splitlines()
                 if l.startswith("00000000000000000000000000000000 00")
                 and not l.split()[-1] == "lo"])


def _tcp(host: str, port: int, timeout: float = 1.5) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def _os_name() -> str:
    release = _read("/etc/os-release") or ""
    for line in release.splitlines():
        if line.startswith("PRETTY_NAME="):
            return line.split("=", 1)[1].strip('"')
    return f"{platform.system()} {platform.release()}"


def _shell() -> str:
    if os.name == "nt":
        return os.environ.get("COMSPEC", "cmd.exe")
    target = os.path.realpath("/bin/sh")
    name = os.path.basename(target)
    return f"/bin/sh -> {name}" + (" (bash also installed)" if os.path.exists("/bin/bash") else "")


def _workspace(path: Path) -> str:
    fstype = "unknown"
    mounts = _read("/proc/mounts") or ""
    best = ""
    for line in mounts.splitlines():
        fields = line.split()
        if len(fields) > 2 and str(path).startswith(fields[1]) and len(fields[1]) > len(best):
            best, fstype = fields[1], fields[2]
    try:
        st = os.statvfs(path)
        size = f"{st.f_blocks * st.f_frsize // (1024 * 1024)} MB"
    except OSError:
        size = "?"
    return f"{path} ({fstype}, {size})"


def collect(agent) -> dict:
    if os.name == "nt":
        return {
            "agent": agent.name, "lab_id": agent.lab_id, "os": f"Windows {platform.version()}",
            "shell": _shell(), "user": os.environ.get("USERNAME", "?"), "uid": None, "gid": None,
            "read_only_root": None, "cap_eff": None, "no_new_privs": None, "pids_max": None,
            "memory_max": None, "cpu_max": None, "internet_reachable": _tcp("1.1.1.1", 443),
            "host_reachable": None, "default_route": None, "workspace": str(agent.workspace),
        }
    import pwd

    uid, gid = os.getuid(), os.getgid()
    try:
        user = pwd.getpwuid(uid).pw_name
    except KeyError:
        user = str(uid)
    try:
        read_only = bool(os.statvfs("/").f_flag & os.ST_RDONLY)
    except OSError:
        read_only = None
    nnp = _proc_status_field("NoNewPrivs")
    default_route = _default_route()
    return {
        "agent": agent.name,
        "lab_id": agent.lab_id,
        "os": _os_name(),
        "shell": _shell(),
        "user": user,
        "uid": uid,
        "gid": gid,
        "read_only_root": read_only,
        "cap_eff": _proc_status_field("CapEff"),
        "no_new_privs": nnp == "1" if nnp is not None else None,
        "pids_max": _read("/sys/fs/cgroup/pids.max"),
        "memory_max": _read("/sys/fs/cgroup/memory.max"),
        "cpu_max": _read("/sys/fs/cgroup/cpu.max"),
        "internet_reachable": _tcp("1.1.1.1", 443),
        # The only path from a container to the host is a gateway route; the lab
        # network is created without one (gateway_mode_ipv4=isolated).
        "host_reachable": default_route,
        "default_route": default_route,
        "workspace": _workspace(agent.workspace),
    }
