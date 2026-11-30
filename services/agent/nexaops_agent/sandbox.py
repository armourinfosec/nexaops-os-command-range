"""Bounded process execution for NexaOps workers.

Every command an agent starts - whether through a shell or as an argument
vector - goes through this module, which adds the controls that keep the lab
contained regardless of what the command does:

* a new session / process group, killed as a whole (SIGKILL) on timeout and
  again when the main process exits, so background jobs cannot linger;
* resource limits in the child: CPU seconds, maximum file size, open files, no
  core dumps;
* a hard wall-clock timeout;
* stdout/stderr capped at 64 KB each (the rest is drained and discarded);
* a minimal environment (no inherited secrets unless a caller passes them).

The container adds the outer boundary (unprivileged user, no capabilities,
read-only root, tmpfs workspace, pids/cpu/memory limits, isolated network).
"""
from __future__ import annotations

import os
import signal
import subprocess
import threading
import time
from dataclasses import dataclass
from typing import Mapping, Sequence

IS_WINDOWS = os.name == "nt"

OUTPUT_CAP = 64 * 1024
FSIZE_LIMIT = 4 * 1024 * 1024
NOFILE_LIMIT = 128
DEFAULT_PATH = "/usr/local/bin:/usr/local/sbin:/usr/bin:/usr/sbin:/bin:/sbin"


@dataclass
class Result:
    stdout: str
    stderr: str
    returncode: int
    duration_ms: int
    timed_out: bool
    stdout_bytes: bytes = b""

    @property
    def output(self) -> str:
        """stdout followed by stderr, as a terminal would show them."""
        if self.stdout and self.stderr:
            sep = "" if self.stdout.endswith("\n") else "\n"
            return self.stdout + sep + self.stderr
        return self.stdout or self.stderr


def _limits(cpu_seconds: int):
    def apply():  # runs in the child between fork and exec
        import resource

        resource.setrlimit(resource.RLIMIT_CPU, (cpu_seconds, cpu_seconds))
        resource.setrlimit(resource.RLIMIT_FSIZE, (FSIZE_LIMIT, FSIZE_LIMIT))
        resource.setrlimit(resource.RLIMIT_NOFILE, (NOFILE_LIMIT, NOFILE_LIMIT))
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))

    return apply


def build_env(home: str, audit_log: str | None, audit_ctx: str | None,
              extra: Mapping[str, str] | None = None) -> dict[str, str]:
    env = {
        "PATH": DEFAULT_PATH,
        "HOME": home,
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "TMPDIR": "/tmp",
    }
    if IS_WINDOWS:
        env = {k: v for k, v in os.environ.items()
               if k.upper() in ("SYSTEMROOT", "WINDIR", "COMSPEC", "PATH", "PATHEXT",
                                "TEMP", "TMP", "USERNAME", "USERDOMAIN", "COMPUTERNAME")}
    if audit_log:
        env["LAB_AUDIT_LOG"] = audit_log
    if audit_ctx:
        env["LAB_AUDIT_CTX"] = audit_ctx
    if extra:
        env.update({str(k): str(v) for k, v in extra.items()})
    return env


class _Drain(threading.Thread):
    """Reads a pipe to EOF, keeping only the first OUTPUT_CAP bytes."""

    def __init__(self, stream):
        super().__init__(daemon=True)
        self.stream = stream
        self.chunks: list[bytes] = []
        self.size = 0
        self.truncated = False

    def run(self):
        try:
            while True:
                block = self.stream.read(8192)
                if not block:
                    break
                if self.size < OUTPUT_CAP:
                    keep = block[: OUTPUT_CAP - self.size]
                    self.chunks.append(keep)
                    self.size += len(keep)
                    if len(keep) < len(block):
                        self.truncated = True
                else:
                    self.truncated = True
        except (OSError, ValueError):
            pass
        finally:
            try:
                self.stream.close()
            except OSError:
                pass

    def data(self) -> bytes:
        return b"".join(self.chunks)


def _kill_group(proc: subprocess.Popen) -> None:
    if IS_WINDOWS:
        subprocess.run(["taskkill", "/T", "/F", "/PID", str(proc.pid)],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
        return
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        pass


def _execute(args, *, use_shell: bool, cwd: str, timeout: float, env: dict[str, str],
             merge_stderr: bool) -> Result:
    started = time.monotonic()
    kwargs = dict(
        cwd=cwd,
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT if merge_stderr else subprocess.PIPE,
        shell=use_shell,
    )
    if IS_WINDOWS:
        kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
    else:
        kwargs["start_new_session"] = True
        kwargs["preexec_fn"] = _limits(int(timeout) + 2)
    try:
        proc = subprocess.Popen(args, **kwargs)
    except FileNotFoundError as exc:
        return Result("", f"{exc.strerror}: {exc.filename}\n", 127,
                      int((time.monotonic() - started) * 1000), False)
    out_reader = _Drain(proc.stdout)
    err_reader = None if merge_stderr else _Drain(proc.stderr)
    out_reader.start()
    if err_reader:
        err_reader.start()
    timed_out = False
    try:
        proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        _kill_group(proc)
        proc.wait()
    # Anything the command left running in its group is stopped as well.
    _kill_group(proc)
    out_reader.join(2)
    if err_reader:
        err_reader.join(2)
    duration_ms = int((time.monotonic() - started) * 1000)
    raw_out = out_reader.data()
    stdout = raw_out.decode("utf-8", "replace")
    stderr = err_reader.data().decode("utf-8", "replace") if err_reader else ""
    if out_reader.truncated:
        stdout += "\n[output truncated]\n"
    return Result(stdout, stderr, proc.returncode, duration_ms, timed_out, raw_out)


def run_shell(command: str, *, cwd: str, timeout: float, env: dict[str, str],
              shell: str = "/bin/sh", merge_stderr: bool = False) -> Result:
    """Run ``command`` through a shell (``<shell> -c <command>``; cmd.exe /c on Windows)."""
    if IS_WINDOWS:
        return _execute(command, use_shell=True, cwd=cwd, timeout=timeout, env=env,
                        merge_stderr=merge_stderr)
    return _execute([shell, "-c", command], use_shell=False, cwd=cwd, timeout=timeout,
                    env=env, merge_stderr=merge_stderr)


def run_argv(argv: Sequence[str], *, cwd: str, timeout: float, env: dict[str, str],
             merge_stderr: bool = False) -> Result:
    """Execute a program directly with an argument vector - no shell involved."""
    return _execute(list(argv), use_shell=False, cwd=cwd, timeout=timeout, env=env,
                    merge_stderr=merge_stderr)
