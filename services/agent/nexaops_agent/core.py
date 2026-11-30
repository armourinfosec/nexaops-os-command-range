"""Agent core: lab state, operation dispatch, reset and completion checks."""
from __future__ import annotations

import base64
import importlib
import json
import logging
import os
import shutil
import socket
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from types import ModuleType
from typing import Any, Callable

from . import sandbox
from .audit import AuditEntry, read_audit
from .errors import UserError

log = logging.getLogger("nexaops.agent")

MODES = ("vulnerable", "secure")
MAX_RECORDS = 300
TRIGGERS = ("interactive", "scheduler")


def utcnow() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def agent_name() -> str:
    return os.environ.get("AGENT_NAME") or socket.gethostname()


class OpContext:
    """What an operation implementation may use: its workspace and bounded execution."""

    def __init__(self, agent: "Agent", request_id: str, user: str, trigger: str):
        self.agent = agent
        self.ws: Path = agent.workspace
        self.request_id = request_id
        self.user = user
        self.trigger = trigger
        self.secrets: dict[str, str] = dict(agent.state.get("secrets", {}))
        self.agent_name = agent.name

    def path(self, *parts: str) -> Path:
        return self.ws.joinpath(*parts)

    def _env(self, env_extra: dict[str, str] | None) -> dict[str, str]:
        return sandbox.build_env(str(self.ws), str(self.agent.audit_path), self.request_id, env_extra)

    def shell(self, command: str, *, shell: str = "/bin/sh", cwd: str | Path | None = None,
              timeout: float = 10, env_extra: dict[str, str] | None = None,
              merge_stderr: bool = False) -> sandbox.Result:
        """Run a command line through a shell (``sh -c``; ``cmd.exe /c`` on Windows)."""
        return sandbox.run_shell(command, shell=shell, cwd=str(cwd or self.ws), timeout=timeout,
                                 env=self._env(env_extra), merge_stderr=merge_stderr)

    def run(self, argv: list[str], *, cwd: str | Path | None = None, timeout: float = 10,
            env_extra: dict[str, str] | None = None, merge_stderr: bool = False) -> sandbox.Result:
        """Execute a program with an argument vector (no shell)."""
        return sandbox.run_argv(argv, cwd=str(cwd or self.ws), timeout=timeout,
                                env=self._env(env_extra), merge_stderr=merge_stderr)


class Evaluation:
    """Facts a lab's ``evaluate`` function may inspect."""

    def __init__(self, agent: "Agent", audit_all: list[AuditEntry], record: dict):
        self.agent = agent
        self.ws = agent.workspace
        self.secrets = agent.state.get("secrets", {})
        self.audit_all = audit_all
        self.record = record
        self.audit = [e for e in audit_all if e.ctx == record["id"]]
        self.last_reset_at = agent.state.get("last_reset_at")

    def vulnerable_records(self, operation: str | None = None) -> list[dict]:
        return [r for r in self.agent.state.get("records", [])
                if r.get("mode") == "vulnerable" and r.get("status") in ("ok", "rejected")
                and (operation is None or r.get("operation") == operation)]

    def audit_for(self, records: list[dict]) -> list[AuditEntry]:
        ids = {r["id"] for r in records}
        return [e for e in self.audit_all if e.ctx in ids]


def _trim(value: Any) -> Any:
    if isinstance(value, dict):
        return {k: _trim(v) for k, v in value.items() if not k.endswith("_b64")}
    if isinstance(value, list):
        return [_trim(v) for v in value[:50]]
    if isinstance(value, str) and len(value) > 2048:
        return value[:2048] + "..."
    return value


class Agent:
    def __init__(self, lab_module: str, workspace: Path | str | None = None, name: str | None = None):
        self.lab_module_name = lab_module
        self.lab: ModuleType = importlib.import_module(f"nexaops_agent.labs.{lab_module}")
        self.workspace = Path(workspace or os.environ.get("WORKSPACE", "/srv/agent"))
        self.name = name or agent_name()
        self.lock = threading.RLock()
        self.state_path = self.workspace / ".state" / "state.json"
        self.audit_path = self.workspace / ".audit" / "exec.log"
        self.state: dict[str, Any] = {}
        self._load_or_reset()

    # ----------------------------------------------------------------- state
    @property
    def lab_id(self) -> str:
        return self.lab.LAB_ID

    def _load_or_reset(self) -> None:
        with self.lock:
            try:
                data = json.loads(self.state_path.read_text("utf-8"))
                if data.get("lab_id") == self.lab_id:
                    self.state = data
                    return
            except (OSError, ValueError):
                pass
            self.reset()

    def _save(self) -> None:
        self.state_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.state_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.state, indent=1), "utf-8")
        os.replace(tmp, self.state_path)

    def reset(self) -> dict:
        """Wipe the workspace, re-seed it and rotate secrets. The mode is kept."""
        with self.lock:
            mode = self.state.get("mode", "vulnerable")
            self.workspace.mkdir(parents=True, exist_ok=True)
            for child in list(self.workspace.iterdir()):
                try:
                    if child.is_dir() and not child.is_symlink():
                        shutil.rmtree(child, ignore_errors=True)
                    else:
                        child.unlink()
                except OSError:
                    log.warning("could not remove %s", child)
            (self.workspace / ".state").mkdir(parents=True, exist_ok=True)
            (self.workspace / ".audit").mkdir(parents=True, exist_ok=True)
            self.audit_path.touch()
            secrets = self.lab.seed(self.workspace) or {}
            self.state = {
                "lab_id": self.lab_id,
                "agent": self.name,
                "mode": mode if mode in MODES else "vulnerable",
                "solved": False,
                "solved_at": None,
                "evidence": [],
                "last_reset_at": utcnow(),
                "operations": 0,
                "records": [],
                "secrets": secrets,
            }
            self._save()
            return self.status()

    def set_mode(self, mode: str) -> dict:
        if mode not in MODES:
            raise UserError("Mode must be 'vulnerable' or 'secure'.")
        with self.lock:
            self.state["mode"] = mode
            self._save()
            return self.status()

    # ------------------------------------------------------------ operations
    def operations(self) -> dict[str, tuple[str, str]]:
        return self.lab.OPERATIONS

    def run_op(self, operation: str, params: dict | None, context: dict | None) -> dict:
        """Run an operation. Raises KeyError (unknown op) or UserError (400)."""
        if operation not in self.lab.OPERATIONS:
            raise KeyError(operation)
        params = params if isinstance(params, dict) else {}
        context = context if isinstance(context, dict) else {}
        trigger = context.get("trigger") if context.get("trigger") in TRIGGERS else "interactive"
        user = "".join(ch for ch in str(context.get("user") or "system") if ch.isprintable())[:64]
        external_id = str(context.get("request_id") or "")[:64]
        with self.lock:
            mode = self.state.get("mode", "vulnerable")
        vulnerable_name, secure_name = self.lab.OPERATIONS[operation]
        func: Callable = getattr(self.lab, vulnerable_name if mode == "vulnerable" else secure_name)
        request_id = uuid.uuid4().hex[:16]
        ctx = OpContext(self, request_id, user, trigger)
        record = {
            "id": request_id,
            "external_id": external_id,
            "operation": operation,
            "trigger": trigger,
            "user": user,
            "mode": mode,
            "started_at": utcnow(),
            "elapsed_ms": 0,
            "status": "ok",
            "result": None,
        }
        started = time.monotonic()
        try:
            result = func(params, ctx)
        except UserError as exc:
            record["status"] = "rejected"
            record["result"] = {"error": exc.message}
            self._finish(record, started, None)
            raise
        except Exception:
            record["status"] = "error"
            self._finish(record, started, None)
            raise
        self._finish(record, started, result)
        return result

    def _finish(self, record: dict, started: float, result: Any) -> None:
        record["elapsed_ms"] = int((time.monotonic() - started) * 1000)
        with self.lock:
            self.state["operations"] = int(self.state.get("operations", 0)) + 1
            if result is not None:
                record["result"] = result
            if (record["mode"] == "vulnerable" and record["status"] in ("ok", "rejected")
                    and not self.state.get("solved")):
                self._evaluate([record], read_audit(self.audit_path))
            if result is not None:
                record["result"] = _trim(result)
            records = self.state.setdefault("records", [])
            records.append(record)
            del records[:-MAX_RECORDS]
            self._save()

    # ------------------------------------------------------------ validation
    def _evaluate(self, records: list[dict], audit_all: list[AuditEntry]) -> None:
        evaluate = getattr(self.lab, "evaluate", None)
        if evaluate is None:
            return
        for record in records:
            if record.get("mode") != "vulnerable" or record.get("status") not in ("ok", "rejected"):
                continue
            try:
                summary = evaluate(record, Evaluation(self, audit_all, record))
            except Exception:  # validation must never break the business operation
                log.exception("evaluation failed")
                summary = None
            if summary:
                self.state["solved"] = True
                self.state["solved_at"] = utcnow()
                self.state.setdefault("evidence", []).append({
                    "at": utcnow(),
                    "summary": summary,
                    "detail": (f"Request {record['id']} ({record['operation']}, "
                               f"{'scheduled run' if record['trigger'] == 'scheduler' else 'interactive'}"
                               f", user {record['user']}, {record['elapsed_ms']} ms)"),
                })
                return

    def status(self) -> dict:
        with self.lock:
            if not self.state.get("solved"):
                recent = [r for r in self.state.get("records", [])[-100:]
                          if r.get("mode") == "vulnerable" and r.get("status") in ("ok", "rejected")]
                if recent:
                    self._evaluate(recent, read_audit(self.audit_path))
                    if self.state.get("solved"):
                        self._save()
            return {
                "lab_id": self.lab_id,
                "agent": self.name,
                "mode": self.state.get("mode", "vulnerable"),
                "solved": bool(self.state.get("solved")),
                "solved_at": self.state.get("solved_at"),
                "evidence": list(self.state.get("evidence", [])),
                "last_reset_at": self.state.get("last_reset_at"),
                "operations": int(self.state.get("operations", 0)),
            }


# ------------------------------------------------------------------ helpers
def b64decode_param(params: dict, key: str, limit: int = 4 * 1024 * 1024) -> bytes:
    value = params.get(key)
    if not isinstance(value, str) or not value:
        raise UserError("The file content is missing.")
    try:
        data = base64.b64decode(value, validate=True)
    except (ValueError, TypeError):
        raise UserError("The file content could not be read.") from None
    if len(data) > limit:
        raise UserError("The file is larger than the 4 MB limit.")
    return data


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def int_param(params: dict, key: str, default: int, low: int, high: int, message: str) -> int:
    value = params.get(key, default)
    if value in (None, ""):
        value = default
    try:
        number = int(str(value).strip())
    except (TypeError, ValueError):
        raise UserError(message) from None
    if not low <= number <= high:
        raise UserError(message)
    return number


def str_param(params: dict, key: str) -> str:
    value = params.get(key, "")
    if value is None:
        return ""
    if not isinstance(value, (str, int, float)):
        raise UserError("The request contains an invalid value.")
    return str(value)
